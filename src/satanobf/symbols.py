"""Conservative renaming for private Python symbols.

Only explicitly private definitions (single leading underscore) are renamed.
Dynamic/reflection-heavy modules are left unchanged rather than guessed at.
"""
from __future__ import annotations

import ast
import secrets
from typing import Dict, List, Optional, Set, Tuple


_REFLECTION_CALLS = {
    "eval", "exec", "getattr", "setattr", "hasattr", "delattr",
    "locals", "globals", "vars", "__import__", "import_module",
}
_REFLECTION_ATTRS = {
    "__dict__", "__name__", "__qualname__", "__annotations__",
    "__getattribute__", "__setattr__", "__getattr__",
}


class _ReflectionInspector(ast.NodeVisitor):
    def __init__(self) -> None:
        self.reasons: List[str] = []

    def visit_Call(self, node: ast.Call) -> None:
        dynamic_import = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "import_module"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "importlib"
        )
        if isinstance(node.func, ast.Name) and node.func.id in _REFLECTION_CALLS:
            reason = f"dynamic/reflection call {node.func.id}()"
            if reason not in self.reasons:
                self.reasons.append(reason)
        elif dynamic_import and "dynamic importlib.import_module() call" not in self.reasons:
            self.reasons.append("dynamic importlib.import_module() call")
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


class _LocalCollector(ast.NodeVisitor):
    """Collect names local to one function without entering nested scopes."""
    def __init__(self) -> None:
        self.names: Set[str] = set()
        self.globals: Set[str] = set()

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.names.add(node.id)

    def visit_arg(self, node: ast.arg) -> None:
        self.names.add(node.arg)

    def visit_Global(self, node: ast.Global) -> None:
        self.globals.update(node.names)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        return

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.names.add(node.name)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.names.add(node.name)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.names.add(node.name)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        return

    def visit_ListComp(self, node: ast.ListComp) -> None:
        return

    def visit_SetComp(self, node: ast.SetComp) -> None:
        return

    def visit_DictComp(self, node: ast.DictComp) -> None:
        return

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        return

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.names.add(alias.asname or alias.name.split(".", 1)[0])

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            if alias.name != "*":
                self.names.add(alias.asname or alias.name)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self.names.add(node.name)
        if node.type:
            self.visit(node.type)
        for statement in node.body:
            self.visit(statement)


def _arguments(args: ast.arguments) -> List[ast.arg]:
    result = [*args.posonlyargs, *args.args, *args.kwonlyargs]
    if args.vararg is not None:
        result.append(args.vararg)
    if args.kwarg is not None:
        result.append(args.kwarg)
    return result


def _contains_unsupported_argument_scope(node: ast.AST) -> bool:
    for child in ast.walk(node):
        if child is node:
            continue
        if isinstance(child, (ast.Lambda, ast.ListComp, ast.SetComp,
                              ast.DictComp, ast.GeneratorExp, ast.Nonlocal)):
            return True
    return False


class PrivateSymbolRenamer(ast.NodeTransformer):
    def __init__(
        self,
        tree: ast.Module,
        *,
        rename_methods: bool = True,
        rename_module_symbols: bool = True,
        blocked_function_arguments: Optional[Set[str]] = None,
    ) -> None:
        self.tree = tree
        self.rename_methods = rename_methods
        self.rename_module_symbols = rename_module_symbols
        self.blocked_function_arguments = blocked_function_arguments or set()
        self.token = secrets.token_hex(4)
        self.counter = 0
        self.used: Set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                self.used.add(node.id)
            elif isinstance(node, ast.arg):
                self.used.add(node.arg)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self.used.add(node.name)
            elif isinstance(node, ast.Attribute):
                self.used.add(node.attr)

        imported: Set[str] = set()
        for node in tree.body:
            if isinstance(node, ast.Import):
                imported.update(alias.asname or alias.name.split(".", 1)[0]
                                 for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.update(alias.asname or alias.name for alias in node.names
                                 if alias.name != "*")
        self.imported = imported
        self.module_names: Dict[str, str] = {}
        self.method_names: Dict[str, Dict[str, str]] = {}
        self.function_args: Dict[str, Dict[str, str]] = {}
        self.method_args: Dict[str, Dict[str, Dict[str, str]]] = {}
        self.scope_stack: List[Tuple[Set[str], Set[str], Dict[str, str]]] = []
        self.class_stack: List[str] = []
        self.function_depth = 0
        self.mapping: Dict[str, Dict[str, str]] = {}

    def _new_name(self) -> str:
        while True:
            candidate = f"_s{self.token}_{self.counter:x}"
            self.counter += 1
            if candidate not in self.used:
                self.used.add(candidate)
                return candidate

    @staticmethod
    def _private(name: str) -> bool:
        return name.startswith("_") and not name.startswith("__")

    def plan(self) -> None:
        if self.rename_module_symbols:
            for node in self.tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    if self._private(node.name) and node.name not in self.imported:
                        self.module_names[node.name] = self._new_name()

        if not self.rename_methods:
            candidates = []
        else:
            candidates = [node for node in self.tree.body if isinstance(node, ast.ClassDef)]

        for node in candidates:
            if not isinstance(node, ast.ClassDef):
                continue
            methods: Dict[str, str] = {}
            method_args: Dict[str, Dict[str, str]] = {}
            candidates = [
                item for item in node.body
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                and self._private(item.name)
            ]
            if any(
                isinstance(child, ast.Call)
                and isinstance(child.func, ast.Name)
                and child.func.id == "super"
                for method in candidates for child in ast.walk(method)
            ):
                candidates = []
            for method in candidates:
                methods[method.name] = self._new_name()
                args_map = self._plan_arguments(method)
                if args_map:
                    method_args[method.name] = args_map
            if methods:
                self.method_names[node.name] = methods
            if method_args:
                self.method_args[node.name] = method_args

        for node in self.tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if (
                    node.name in self.module_names
                    and node.name not in self.blocked_function_arguments
                ):
                    args_map = self._plan_arguments(node)
                    if args_map:
                        self.function_args[node.name] = args_map

        if self.module_names:
            self.mapping["<module-definitions>"] = dict(self.module_names)
        for class_name, methods in self.method_names.items():
            self.mapping[f"{class_name}.<methods>"] = dict(methods)
        for function_name, args_map in self.function_args.items():
            self.mapping[f"{function_name}.<arguments>"] = dict(args_map)
        for class_name, functions in self.method_args.items():
            for function_name, args_map in functions.items():
                self.mapping[f"{class_name}.{function_name}.<arguments>"] = dict(args_map)

    def _plan_arguments(self, node: ast.AST) -> Dict[str, str]:
        args = getattr(node, "args", None)
        if args is None or _contains_unsupported_argument_scope(node):
            return {}
        collector = _LocalCollector()
        for statement in getattr(node, "body", []):
            collector.visit(statement)
        names = {arg.arg for arg in _arguments(args)}
        names.difference_update({"self", "cls"})
        names.difference_update(collector.globals)
        return {name: self._new_name() for name in sorted(names)}

    def _resolve(self, name: str) -> str:
        for local_names, global_names, mapping in reversed(self.scope_stack):
            if name in global_names:
                return self.module_names.get(name, name)
            if name in local_names:
                return mapping.get(name, name)
        return self.module_names.get(name, name)

    def _visit_function(self, node: ast.AST) -> ast.AST:
        original_name = node.name
        current_class = self.class_stack[-1] if self.class_stack else None
        if current_class is not None and self.function_depth == 0:
            method_map = self.method_names.get(current_class, {})
            argument_map = self.method_args.get(current_class, {}).get(original_name, {})
            if original_name in method_map:
                node.name = method_map[original_name]
        elif current_class is None and self.function_depth == 0:
            argument_map = self.function_args.get(original_name, {})
            if original_name in self.module_names:
                node.name = self.module_names[original_name]
        else:
            argument_map = {}

        original_arguments = {argument.arg for argument in _arguments(node.args)}
        node.decorator_list = [self.visit(item) for item in node.decorator_list]
        node.args.defaults = [self.visit(item) for item in node.args.defaults]
        node.args.kw_defaults = [
            self.visit(item) if item is not None else None
            for item in node.args.kw_defaults
        ]
        for argument in _arguments(node.args):
            if argument.annotation is not None:
                argument.annotation = self.visit(argument.annotation)
            if argument.arg in argument_map:
                argument.arg = argument_map[argument.arg]
        if getattr(node, "returns", None) is not None:
            node.returns = self.visit(node.returns)

        collector = _LocalCollector()
        for statement in node.body:
            collector.visit(statement)
        local_names = set(collector.names) | original_arguments | set(argument_map)
        self.scope_stack.append((local_names, set(collector.globals), argument_map))
        self.function_depth += 1
        node.body = [self.visit(statement) for statement in node.body]
        self.function_depth -= 1
        self.scope_stack.pop()
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        return self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> ast.AST:
        return self._visit_function(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> ast.AST:
        original_name = node.name
        node.decorator_list = [self.visit(item) for item in node.decorator_list]
        node.bases = [self.visit(item) for item in node.bases]
        node.keywords = [self.visit(item) for item in node.keywords]
        if original_name in self.module_names and not self.class_stack and self.function_depth == 0:
            node.name = self.module_names[original_name]
        self.class_stack.append(original_name)
        node.body = [self.visit(item) for item in node.body]
        self.class_stack.pop()
        return node

    def visit_Name(self, node: ast.Name) -> ast.AST:
        node.id = self._resolve(node.id)
        return node

    def visit_Global(self, node: ast.Global) -> ast.AST:
        node.names = [self.module_names.get(name, name) for name in node.names]
        return node

    def visit_Attribute(self, node: ast.Attribute) -> ast.AST:
        original_attr = node.attr
        receiver = node.value
        current_class = self.class_stack[-1] if self.class_stack else None
        if current_class is not None:
            methods = self.method_names.get(current_class, {})
            if original_attr in methods and isinstance(receiver, ast.Name):
                if receiver.id in {"self", "cls", current_class}:
                    node.attr = methods[original_attr]
        else:
            for class_name, methods in self.method_names.items():
                if original_attr in methods and isinstance(receiver, ast.Name) and receiver.id == class_name:
                    node.attr = methods[original_attr]
                    break
        node.value = self.visit(node.value)
        return node

    def visit_Call(self, node: ast.Call) -> ast.AST:
        function_args: Dict[str, str] = {}
        if isinstance(node.func, ast.Name):
            original_name = node.func.id
            if original_name in self.module_names and self._resolve(original_name) == self.module_names[original_name]:
                function_args = self.function_args.get(original_name, {})
        elif isinstance(node.func, ast.Attribute):
            original_attr = node.func.attr
            receiver = node.func.value
            current_class = self.class_stack[-1] if self.class_stack else None
            if current_class is not None and isinstance(receiver, ast.Name):
                if receiver.id in {"self", "cls", current_class}:
                    function_args = self.method_args.get(current_class, {}).get(original_attr, {})
            elif isinstance(receiver, ast.Name):
                function_args = self.method_args.get(receiver.id, {}).get(original_attr, {})
        for keyword in node.keywords:
            if keyword.arg in function_args:
                keyword.arg = function_args[keyword.arg]
        node.func = self.visit(node.func)
        node.args = [self.visit(item) for item in node.args]
        node.keywords = [self.visit(item) for item in node.keywords]
        return node


def rename_private_symbols(
    tree: ast.Module, *, rename_methods: bool = True,
    rename_module_symbols: bool = True,
) -> Tuple[ast.Module, Dict[str, Dict[str, str]], Tuple[str, ...]]:
    inspector = _ReflectionInspector()
    inspector.visit(tree)
    if inspector.reasons:
        warning = (
            "Private symbol renaming was skipped because dynamic/reflection access was found: "
            + ", ".join(inspector.reasons)
        )
        return tree, {}, (warning,)
    renamer = PrivateSymbolRenamer(
        tree, rename_methods=rename_methods,
        rename_module_symbols=rename_module_symbols,
    )
    renamer.plan()
    if not renamer.mapping:
        return tree, {}, ()
    transformed = renamer.visit(tree)
    ast.fix_missing_locations(transformed)
    return transformed, renamer.mapping, ()
