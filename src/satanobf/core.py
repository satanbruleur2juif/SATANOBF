"""Public API and file/project orchestration."""
from __future__ import annotations

import ast
import importlib.util
import json
import os
import shutil
import tempfile
import tokenize
from dataclasses import dataclass, replace, replace
from pathlib import Path
from typing import Dict, Optional, Set, Tuple, Union

from .exceptions import InputPathError, OutputValidationError, SourceParseError
from .transform_v125 import transform_source
from .project_symbols import rename_project_private_symbols

PathLike = Union[str, os.PathLike[str]]
IGNORED_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "__pycache__", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", "build", "dist", "node_modules",
}


@dataclass(frozen=True)
class ObfuscationOptions:
    rename_locals: bool = True
    encode_strings: bool = False
    encode_numbers: bool = False
    encode_bytes: bool = False
    encode_floats: bool = False
    control_flow: bool = False
    encoding_rounds: int = 1
    use_runtime: bool = False
    rename_builtins: bool = False
    rename_private: bool = False
    license_public_key: Optional[bytes] = None
    license_file_name: str = "SATANOBF.license"
    license_product: str = "SATANOBF protected script"
    rename_private_methods: bool = True
    rename_private_arguments: bool = True


@dataclass(frozen=True)
class ObfuscationResult:
    code: str
    mapping: Dict[str, Dict[str, str]]
    warnings: Tuple[str, ...] = ()


def obfuscate_source(source: str, *, options: Optional[ObfuscationOptions] = None,
                     filename: str = "<string>") -> ObfuscationResult:
    selected = options or ObfuscationOptions()
    try:
        transformed = transform_source(
            source,
            rename_locals=selected.rename_locals,
            encode_strings=selected.encode_strings,
            encode_numbers=selected.encode_numbers,
            encode_bytes=selected.encode_bytes,
            encode_floats=selected.encode_floats,
            control_flow=selected.control_flow,
            encoding_rounds=selected.encoding_rounds,
            use_runtime=selected.use_runtime,
            rename_builtins=selected.rename_builtins,
            rename_private=selected.rename_private,
            rename_private_methods=selected.rename_private_methods,
            rename_private_arguments=selected.rename_private_arguments,
            license_public_key=selected.license_public_key,
            license_file_name=selected.license_file_name,
            license_product=selected.license_product,
            filename=filename,
        )
    except ValueError as exc:
        message = str(exc)
        if message.startswith("Unable to parse"):
            raise SourceParseError(message) from exc
        raise OutputValidationError(message) from exc
    return ObfuscationResult(transformed.code, transformed.mapping, transformed.warnings)


def _read(path: Path) -> str:
    try:
        with tokenize.open(str(path)) as stream:
            return stream.read()
    except (OSError, UnicodeError, SyntaxError) as exc:
        raise InputPathError(f"Cannot read '{path}': {exc}") from exc


def _atomic_write(path: Path, text: str, mode: Optional[int] = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="\n",
                                         dir=str(path.parent), prefix=f".{path.name}.",
                                         suffix=".tmp", delete=False) as stream:
            temp_name = stream.name
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        if mode is not None:
            os.chmod(temp_name, mode)
        os.replace(temp_name, path)
    except OSError:
        if temp_name:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
        raise



_REFLECTION_CALLS = {
    "eval", "exec", "getattr", "setattr", "hasattr", "delattr",
    "locals", "globals", "vars", "__import__",
}
_REFLECTION_ATTRS = {
    "__dict__", "__name__", "__qualname__", "__annotations__",
    "__getattribute__", "__setattr__", "__getattr__", "import_module",
}


class _ProjectReflectionInspector(ast.NodeVisitor):
    def __init__(self) -> None:
        self.reasons: list[str] = []

    def visit_Call(self, node: ast.Call) -> None:
        name = None
        if isinstance(node.func, ast.Name):
            name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            name = node.func.attr
        if name in _REFLECTION_CALLS or name == "import_module":
            reason = f"dynamic/reflection call {name}()"
            if reason not in self.reasons:
                self.reasons.append(reason)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr in _REFLECTION_ATTRS:
            reason = f"reflection attribute {node.attr}"
            if reason not in self.reasons:
                self.reasons.append(reason)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if node.id == "__all__" and "__all__ export declarations" not in self.reasons:
            self.reasons.append("__all__ export declarations")


def _project_module_name(relative: Path) -> Optional[str]:
    parts = list(relative.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts) or None


def _resolve_project_import(
    module: Optional[str], level: int, current_module: Optional[str],
    is_package: bool,
) -> Optional[str]:
    if not level:
        return module
    if not current_module:
        return None
    package = current_module if is_package else current_module.rpartition(".")[0]
    if not package:
        return None
    try:
        return importlib.util.resolve_name("." * level + (module or ""), package)
    except (ImportError, ValueError):
        return None


class _ProjectPrivateImportRewriter(ast.NodeTransformer):
    def __init__(
        self,
        tree: ast.Module,
        *,
        current_module: Optional[str],
        is_package: bool,
        module_names: Set[str],
        exports: Dict[str, Dict[str, str]],
    ) -> None:
        self.current_module = current_module
        self.is_package = is_package
        self.module_names = module_names
        self.exports = exports
        self.prefix_modules: Dict[Tuple[str, ...], Set[str]] = {}
        self.changed = False
        self._scan_imports(tree)

    def _add_prefix(self, prefix: Tuple[str, ...], module: str) -> None:
        self.prefix_modules.setdefault(prefix, set()).add(module)

    def _scan_imports(self, tree: ast.Module) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    parts = tuple(alias.name.split("."))
                    if alias.asname:
                        self._add_prefix((alias.asname,), alias.name)
                    else:
                        for size in range(1, len(parts) + 1):
                            candidate = ".".join(parts[:size])
                            if candidate in self.module_names:
                                self._add_prefix(parts[:size], candidate)
            elif isinstance(node, ast.ImportFrom):
                module = _resolve_project_import(
                    node.module, node.level, self.current_module, self.is_package
                )
                if not module:
                    continue
                names = self.exports.get(module, {})
                for alias in node.names:
                    replacement = names.get(alias.name)
                    if replacement:
                        alias.name = replacement
                        if alias.asname is None:
                            alias.asname = alias.name if alias.name == replacement else alias.asname
                        if alias.asname is None:
                            alias.asname = next(
                                (name for name, value in names.items() if value == replacement),
                                None,
                            )
                        self.changed = True
                    elif alias.name != "*":
                        candidate = f"{module}.{alias.name}"
                        if candidate in self.module_names:
                            local_name = alias.asname or alias.name
                            self._add_prefix((local_name,), candidate)

    @staticmethod
    def _attribute_parts(node: ast.Attribute) -> Tuple[str, ...]:
        parts = [node.attr]
        value = node.value
        while isinstance(value, ast.Attribute):
            parts.append(value.attr)
            value = value.value
        if isinstance(value, ast.Name):
            parts.append(value.id)
            return tuple(reversed(parts))
        return ()

    def visit_Attribute(self, node: ast.Attribute) -> ast.AST:
        self.generic_visit(node)
        parts = self._attribute_parts(node)
        if len(parts) < 2:
            return node
        for size in sorted(self.prefix_modules, key=len, reverse=True):
            if len(parts) <= len(size) or parts[:len(size)] != size:
                continue
            candidates = self.prefix_modules[size]
            if len(candidates) != 1:
                continue
            module = next(iter(candidates))
            symbol = parts[len(size)]
            replacement = self.exports.get(module, {}).get(symbol)
            if replacement:
                node.attr = replacement
                self.changed = True
                break
        return node


def _rewrite_project_private_imports(
    root: Path,
    output_dir: Path,
    files: list[Path],
    results: Dict[str, ObfuscationResult],
) -> Dict[str, ObfuscationResult]:
    module_by_file: Dict[str, Optional[str]] = {}
    module_paths: Dict[str, list[str]] = {}
    for source in files:
        relative = source.relative_to(root).as_posix()
        module = _project_module_name(Path(relative))
        module_by_file[relative] = module
        if module:
            module_paths.setdefault(module, []).append(relative)

    module_names = {name for name, paths in module_paths.items() if len(paths) == 1}
    exports: Dict[str, Dict[str, str]] = {}
    for relative, result in results.items():
        module = module_by_file.get(relative)
        if module in module_names:
            definitions = result.mapping.get("<module-definitions>", {})
            if definitions:
                exports[module] = definitions

    for relative, result in list(results.items()):
        module = module_by_file.get(relative)
        if not module:
            continue
        tree = ast.parse(result.code, filename=relative)
        rewriter = _ProjectPrivateImportRewriter(
            tree,
            current_module=module,
            is_package=Path(relative).name == "__init__.py",
            module_names=module_names,
            exports=exports,
        )
        if not rewriter.changed:
            continue
        tree = rewriter.visit(tree)
        ast.fix_missing_locations(tree)
        try:
            rewritten = ast.unparse(tree).rstrip() + "\n"
            if result.code.startswith("#!"):
                rewritten = result.code.splitlines()[0] + "\n" + rewritten
            compile(rewritten, relative, "exec")
        except (SyntaxError, ValueError, TypeError) as exc:
            raise OutputValidationError(
                f"Cross-module import rewrite failed for '{relative}': {exc}"
            ) from exc
        source_path = root / Path(relative)
        _atomic_write(
            output_dir / Path(relative),
            rewritten,
            source_path.stat().st_mode & 0o777,
        )
        results[relative] = ObfuscationResult(rewritten, result.mapping, result.warnings)
    return results



def obfuscate_file(input_path: PathLike, output_path: PathLike, *,
                   options: Optional[ObfuscationOptions] = None) -> ObfuscationResult:
    source_path, destination = Path(input_path), Path(output_path)
    if not source_path.is_file() or source_path.suffix.lower() != ".py":
        raise InputPathError(f"Input must be an existing .py file: {source_path}")
    if source_path.resolve() == destination.resolve():
        raise InputPathError("Output file must not overwrite the original source.")
    result = obfuscate_source(_read(source_path), options=options, filename=str(source_path))
    try:
        _atomic_write(destination, result.code, source_path.stat().st_mode & 0o777)
    except OSError as exc:
        raise InputPathError(f"Cannot write '{destination}': {exc}") from exc
    return result


def obfuscate_project(input_path: PathLike, output_dir: PathLike, *,
                      options: Optional[ObfuscationOptions] = None) -> Dict[str, ObfuscationResult]:
    root, out = Path(input_path), Path(output_dir)
    if not root.is_dir():
        raise InputPathError(f"Input directory does not exist: {root}")
    if root.resolve() == out.resolve():
        raise InputPathError("Output directory must not be the same as the input directory.")
    files = []
    for current, dirs, names in os.walk(root):
        current_path = Path(current)
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS
                   and not (current_path / d).resolve().is_relative_to(out.resolve())]
        files.extend(current_path / n for n in names
                     if n.lower().endswith(".py") and not (current_path / n).is_symlink())
    files.sort()
    if not files:
        raise InputPathError(f"No Python files found in: {root}")
    selected = options or ObfuscationOptions()
    project_options = replace(
        selected, rename_private_methods=False, rename_private_arguments=False
    ) if selected.rename_private else selected

    module_paths: Dict[str, list[Path]] = {}
    for source in files:
        module = _project_module_name(source.relative_to(root))
        if module:
            module_paths.setdefault(module, []).append(source)

    reflection_warning = None
    if selected.rename_private and (root / "__init__.py").is_file():
        reflection_warning = (
            "Project-wide private renaming was skipped because the input root is a "
            "package and its import name cannot be inferred safely."
        )
    elif selected.rename_private:
        for source in files:
            try:
                inspector = _ProjectReflectionInspector()
                inspector.visit(ast.parse(_read(source), filename=str(source)))
            except (SyntaxError, ValueError):
                continue
            if inspector.reasons:
                reflection_warning = (
                    f"Project-wide private renaming was skipped because dynamic/reflection "
                    f"access was found in '{source.relative_to(root).as_posix()}': "
                    + ", ".join(inspector.reasons)
                )
                break

    results: Dict[str, ObfuscationResult] = {}
    for source in files:
        relative = source.relative_to(root)
        relative_name = relative.as_posix()
        module = _project_module_name(relative)
        file_options = project_options
        extra_warnings = []
        if reflection_warning:
            file_options = replace(file_options, rename_private=False)
            extra_warnings.append(reflection_warning)
        elif selected.rename_private and module and len(module_paths.get(module, [])) > 1:
            file_options = replace(file_options, rename_private=False)
            extra_warnings.append(
                f"Private symbol renaming was skipped for ambiguous project module '{module}'."
            )
        result = obfuscate_file(source, out / relative, options=file_options)
        if extra_warnings:
            result = ObfuscationResult(
                result.code, result.mapping, result.warnings + tuple(extra_warnings)
            )
        results[relative_name] = result

    if selected.rename_private and not reflection_warning:
        results = _rewrite_project_private_imports(root, out, files, results)
    return results


def write_mapping(path: PathLike, results: Dict[str, ObfuscationResult]) -> None:
    payload = {
        "tool": "SATANOBF", "format_version": 1,
        "files": {name: result.mapping for name, result in sorted(results.items()) if result.mapping},
    }
    try:
        _atomic_write(Path(path), json.dumps(payload, indent=2, sort_keys=True) + "\n")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except OSError as exc:
        raise InputPathError(f"Cannot write mapping file '{path}': {exc}") from exc


def copy_project_data(input_path: PathLike, output_dir: PathLike) -> int:
    root, out = Path(input_path), Path(output_dir)
    if not root.is_dir() or root.resolve() == out.resolve():
        raise InputPathError("Input and output directories must be different existing directories.")
    secret_names = {"id_rsa", "id_ed25519", ".env"}
    secret_suffixes = {".pem", ".key", ".p12", ".pfx", ".ppk", ".jks", ".keystore", ".pyc", ".pyo"}
    copied = 0
    for current, dirs, names in os.walk(root):
        base = Path(current)
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS
                   and not (base / d).resolve().is_relative_to(out.resolve())]
        for name in names:
            src = base / name
            if src.is_symlink() or src.suffix.lower() == ".py":
                continue
            if name.lower() in secret_names or name.lower().startswith(".env.") or src.suffix.lower() in secret_suffixes:
                continue
            target = out / src.relative_to(root)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)
            copied += 1
    return copied
