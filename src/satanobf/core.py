"""Public API and file/project orchestration."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import tokenize
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Dict, Optional, Tuple, Union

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
    strong_xor: bool = False
    rename_builtins: bool = False
    rename_private: bool = False
    license_public_key: Optional[bytes] = None
    license_file_name: str = "SATANOBF.license"
    license_product: str = "SATANOBF protected script"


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
            strong_xor=selected.strong_xor,
            rename_builtins=selected.rename_builtins,
            rename_private=selected.rename_private,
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
        dirs[:] = [
            directory for directory in dirs
            if directory not in IGNORED_DIRS
            and not (current_path / directory).resolve().is_relative_to(out.resolve())
        ]
        files.extend(
            current_path / name
            for name in names
            if name.lower().endswith(".py") and not (current_path / name).is_symlink()
        )
    files.sort()
    if not files:
        raise InputPathError(f"No Python files found in: {root}")

    package_root = (root / "__init__.py").is_file()
    symbol_paths = {
        source.relative_to(root).as_posix(): (
            (Path(root.name) / source.relative_to(root)).as_posix()
            if package_root else source.relative_to(root).as_posix()
        )
        for source in files
    }
    sources = {
        symbol_paths[source.relative_to(root).as_posix()]: _read(source)
        for source in files
    }

    selected = options or ObfuscationOptions()
    project_mappings: Dict[str, Dict[str, Dict[str, str]]] = {}
    project_warnings: Dict[str, Tuple[str, ...]] = {}
    file_options = selected
    if selected.rename_private:
        sources, project_mappings, project_warnings = rename_project_private_symbols(sources)
        file_options = replace(selected, rename_private=False)

    results: Dict[str, ObfuscationResult] = {}
    for source in files:
        relative = source.relative_to(root)
        relative_name = relative.as_posix()
        symbol_name = symbol_paths[relative_name]
        transformed = obfuscate_source(
            sources[symbol_name],
            options=file_options,
            filename=str(source),
        )
        mapping = dict(project_mappings.get(symbol_name, {}))
        mapping.update(transformed.mapping)
        warnings = tuple(project_warnings.get(symbol_name, ())) + transformed.warnings
        result = ObfuscationResult(transformed.code, mapping, warnings)
        destination_relative = Path(symbol_name) if package_root else relative
        destination = out / destination_relative
        try:
            _atomic_write(destination, result.code, source.stat().st_mode & 0o777)
        except OSError as exc:
            raise InputPathError(f"Cannot write '{destination}': {exc}") from exc
        results[relative_name] = result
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
            relative = src.relative_to(root)
            if (root / "__init__.py").is_file():
                relative = Path(root.name) / relative
            target = out / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)
            copied += 1
    return copied
