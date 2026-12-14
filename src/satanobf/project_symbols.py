"""Conservative project-wide renaming for statically imported private names."""
from __future__ import annotations

import ast
from pathlib import PurePosixPath
from typing import Dict, Mapping, Optional, Set, Tuple

from .symbols import PrivateSymbolRenamer, _ReflectionInspector


def _module_name(relative_path: str) -> str:
    path = PurePosixPath(relative_path)
    parts = list(path.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _resolve_import(relative_path: str, module_name: str, node: ast.ImportFrom) -> Optional[str]:
    if node.level == 0:
        return node.module
    if not module_name:
        return None

    parts = module_name.split(".")
    package_parts = parts if PurePosixPath(relative_path).name == "__init__.py" else parts[:-1]
    remove = node.level - 1
    if remove > len(package_parts):
        return None
    base = package_parts[:len(package_parts) - remove]
    suffix = node.module.split(".") if node.module else []
    resolved = ".".join([*base, *suffix])
    return resolved or None


def _mark_module_access(module: str, known_modules: Set[str], skipped: Set[str]) -> None:
    parts = module.split(".")
    for index in range(1, len(parts) + 1):
        parent = ".".join(parts[:index])
        if parent in known_modules:
            skipped.add(parent)
    for candidate in known_modules:
        if (
            candidate == module
            or candidate.startswith(module + ".")
            or module.endswith("." + candidate)
        ):
            skipped.add(candidate)


def _only_direct_calls(tree: ast.Module, name: str, imported_alias: ast.alias) -> bool:
    parents = {
        child: parent
        for parent in ast.walk(tree)
        for child in ast.iter_child_nodes(parent)
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.arg) and node.arg == name:
            return False
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name == name:
                return False
        if isinstance(node, ast.ExceptHandler) and node.name == name:
            return False
        if isinstance(node, ast.alias):
            if node is imported_alias:
                continue
            parent = parents.get(node)
            if isinstance(parent, ast.Import):
                bound_name = node.asname or node.name.split(".", 1)[0]
            elif isinstance(parent, ast.ImportFrom):
                if node.name == "*":
                    return False
                bound_name = node.asname or node.name
            else:
                continue
            if bound_name == name:
                return False
        if type(node).__name__ in {"MatchAs", "MatchStar"} and getattr(node, "name", None) == name:
            return False
        if type(node).__name__ == "MatchMapping" and getattr(node, "rest", None) == name:
            return False
        if not isinstance(node, ast.Name) or node.id != name:
            continue
        if not isinstance(node.ctx, ast.Load):
            return False
        parent = parents.get(node)
        if not isinstance(parent, ast.Call) or parent.func is not node:
            return False
        if any(keyword.arg is None for keyword in parent.keywords):
            return False
    return True


class _ImportedKeywordRenamer(ast.NodeTransformer):
    def __init__(self, aliases: Dict[str, Dict[str, str]]) -> None:
        self.aliases = aliases

    def visit_Call(self, node: ast.Call) -> ast.AST:
        if isinstance(node.func, ast.Name):
            mapping = self.aliases.get(node.func.id, {})
            for keyword in node.keywords:
                if keyword.arg in mapping:
                    keyword.arg = mapping[keyword.arg]
        return self.generic_visit(node)


def rename_project_private_symbols(
    sources: Mapping[str, str],
) -> Tuple[Dict[str, str], Dict[str, Dict[str, Dict[str, str]]], Dict[str, Tuple[str, ...]]]:
    """Rename private module symbols and update supported static imports."""
    trees: Dict[str, ast.Module] = {}
    module_for_path: Dict[str, str] = {}

    for relative_path, source in sources.items():
        try:
            trees[relative_path] = ast.parse(source, filename=relative_path, type_comments=True)
        except (SyntaxError, ValueError, TypeError):
            warning = "Project-wide private renaming was skipped because a source file could not be parsed."
            return dict(sources), {}, {path: (warning,) for path in sources}
        module_for_path[relative_path] = _module_name(relative_path)

    for relative_path, tree in trees.items():
        inspector = _ReflectionInspector()
        inspector.visit(tree)
        if inspector.reasons:
            warning = (
                f"Project-wide private renaming was skipped because '{relative_path}' uses "
                + ", ".join(inspector.reasons)
                + "."
            )
            return dict(sources), {}, {path: (warning,) for path in sources}

    files_by_module: Dict[str, list[str]] = {}
    for relative_path, module_name in module_for_path.items():
        if module_name:
            files_by_module.setdefault(module_name, []).append(relative_path)

    known_modules = set(files_by_module)
    unique_files = {
        module: paths[0]
        for module, paths in files_by_module.items()
        if len(paths) == 1
    }
    skipped_modules: Set[str] = set()
    import_records: list[tuple[str, ast.alias, str]] = []

    for relative_path, tree in trees.items():
        current_module = module_for_path[relative_path]
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    _mark_module_access(alias.name, known_modules, skipped_modules)
            elif isinstance(node, ast.ImportFrom):
                target = _resolve_import(relative_path, current_module, node)
                if target not in known_modules:
                    continue
                for alias in node.names:
                    if alias.name == "*":
                        _mark_module_access(target, known_modules, skipped_modules)
                        continue
                    child_module = f"{target}.{alias.name}" if target else alias.name
                    if child_module in known_modules:
                        _mark_module_access(child_module, known_modules, skipped_modules)
                        continue
                    import_records.append((relative_path, alias, target))

    blocked_arguments: Dict[str, Set[str]] = {}
    imported_targets: Dict[Tuple[str, str], Set[Tuple[str, str]]] = {}
    for importer_path, alias, target in import_records:
        target_file = unique_files.get(target)
        if target_file is None:
            continue
        local_name = alias.asname or alias.name
        imported_targets.setdefault((importer_path, local_name), set()).add(
            (target_file, alias.name)
        )
        if not _only_direct_calls(trees[importer_path], local_name, alias):
            blocked_arguments.setdefault(target_file, set()).add(alias.name)

    for (importer_path, local_name), targets in imported_targets.items():
        if len(targets) > 1:
            for target_file, function_name in targets:
                blocked_arguments.setdefault(target_file, set()).add(function_name)

    renamers: Dict[str, PrivateSymbolRenamer] = {}
    for relative_path, tree in trees.items():
        module_name = module_for_path[relative_path]
        may_rename_module = (
            module_name in unique_files
            and module_name not in skipped_modules
            and unique_files[module_name] == relative_path
        )
        renamer = PrivateSymbolRenamer(
            tree,
            rename_methods=False,
            rename_module_symbols=may_rename_module,
            blocked_function_arguments=blocked_arguments.get(relative_path, set()),
        )
        renamer.plan()
        renamers[relative_path] = renamer

    imported_arguments: Dict[str, Dict[str, str]] = {}
    ambiguous_aliases: Set[str] = set()
    for importer_path, alias, target in import_records:
        target_file = unique_files.get(target)
        if target_file is None:
            continue
        target_renamer = renamers[target_file]
        original_name = alias.name
        local_name = alias.asname or original_name
        renamed_name = target_renamer.module_names.get(original_name)
        if renamed_name:
            alias.name = renamed_name
            if alias.asname is None:
                alias.asname = original_name
        argument_mapping = target_renamer.function_args.get(original_name)
        if argument_mapping:
            current = imported_arguments.setdefault(importer_path, {})
            if local_name in current and current[local_name] != argument_mapping:
                ambiguous_aliases.add(local_name)
            else:
                current[local_name] = argument_mapping

    mappings: Dict[str, Dict[str, Dict[str, str]]] = {}
    warnings: Dict[str, Tuple[str, ...]] = {}
    rewritten: Dict[str, str] = {}

    for relative_path, tree in trees.items():
        renamer = renamers[relative_path]
        transformed = renamer.visit(tree)
        aliases = {
            name: mapping for name, mapping in imported_arguments.get(relative_path, {}).items()
            if name not in ambiguous_aliases
        }
        if aliases:
            transformed = _ImportedKeywordRenamer(aliases).visit(transformed)
        ast.fix_missing_locations(transformed)
        output = ast.unparse(transformed).rstrip() + "\n"
        source = sources[relative_path]
        if source.startswith("#!"):
            output = source.splitlines()[0] + "\n" + output
        rewritten[relative_path] = output

        if renamer.mapping:
            mappings[relative_path] = renamer.mapping
        messages = []
        module_name = module_for_path[relative_path]
        if module_name in skipped_modules:
            messages.append(
                f"Private module symbols were kept unchanged in '{module_name}' because it is accessed "
                "through module or wildcard imports."
            )
        elif module_name in files_by_module and len(files_by_module[module_name]) > 1:
            messages.append(
                f"Private module symbols were kept unchanged because module name '{module_name}' is ambiguous."
            )
        has_private_methods = any(
            isinstance(node, ast.ClassDef)
            and any(
                isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                and item.name.startswith("_") and not item.name.startswith("__")
                for item in node.body
            )
            for node in trees[relative_path].body
        )
        if has_private_methods:
            messages.append(
                "Private class methods were kept unchanged in project mode because their external call sites "
                "cannot be resolved safely."
            )
        if messages:
            warnings[relative_path] = tuple(messages)

    return rewritten, mappings, warnings
