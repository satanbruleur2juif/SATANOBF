"""AST transformations used by SATANOBF.

The transformer is deliberately conservative. It only renames statically
identified function-local bindings. When dynamic scope features make that
unsafe, local renaming is disabled for the whole source file.
"""

from __future__ import annotations

import ast
import secrets
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple


_DYNAMIC_SCOPE_CALLS = {"eval", "exec", "locals", "globals", "vars"}
_UNSAFE_NODE_NAMES = (
    "Lambda",
    "ListComp",
    "SetComp",
    "DictComp",
    "GeneratorExp",
    "NamedExpr",
    "Match",
    "Nonlocal",
)


@dataclass
class ScopeInfo:
    """Static information about one function scope."""

    node: ast.AST
    qualified_name: str
    local_names: Set[str] = field(default_factory=set)
    global_names: Set[str] = field(default_factory=set)
    mapping: Dict[str, str] = field(default_factory=dict)


class _SafetyInspector(ast.NodeVisitor):
    """Detect constructs that make local-name rewriting unsafe."""

    def __init__(self) -> None:
        self.reasons: List[str] = []
        self.function_depth = 0

    def _add(self, reason: str) -> None:
        if reason not in self.reasons:
            self.reasons.append(reason)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._add("lambda expressions")
        self.generic_visit(node)

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._add("comprehensions")
        self.generic_visit(node)

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._add("comprehensions")
        self.generic_visit(node)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._add("comprehensions")
        self.generic_visit(node)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._add("comprehensions")
        self.generic_visit(node)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self._add("assignment expressions")
        self.generic_visit(node)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        self._add("nonlocal declarations")

    def visit_Match(self, node: ast.AST) -> None:
        self._add("structural pattern matching")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Name) and node.func.id in _DYNAMIC_SCOPE_CALLS:
            self._add(f"dynamic scope access ({node.func.id})")
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr in {
            "_getframe", "currentframe", "f_locals", "f_globals",
            "co_varnames", "co_freevars", "co_cellvars",
        }:
            self._add("frame or code-object introspection")
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.function_depth += 1
        self.generic_visit(node)
        self.function_depth -= 1

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.function_depth += 1
        self.generic_visit(node)
        self.function_depth -= 1

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        if self.function_depth:
            self._add("a class defined inside a function")
        self.generic_visit(node)


class _BindingCollector(ast.NodeVisitor):
    """Collect names bound directly in one function, excluding child scopes."""

    def __init__(self, root: ast.AST) -> None:
        self.root = root
        self.locals: Set[str] = set()
        self.globals: Set[str] = set()
        self.blocked: Set[str] = set()

    def collect(self) -> Tuple[Set[str], Set[str], Set[str]]:
        for statement in getattr(self.root, "body", []):
            self.visit(statement)
        return self.locals, self.globals, self.blocked

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.locals.add(node.id)

    def visit_Global(self, node: ast.Global) -> None:
        self.globals.update(node.names)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        return

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.locals.add(node.name)
        self.blocked.add(node.name)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.locals.add(node.name)
        self.blocked.add(node.name)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.locals.add(node.name)
        self.blocked.add(node.name)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        return

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound_name = alias.asname or alias.name.split(".", 1)[0]
            self.locals.add(bound_name)
            self.blocked.add(bound_name)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            if alias.name != "*":
                bound_name = alias.asname or alias.name
                self.locals.add(bound_name)
                self.blocked.add(bound_name)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self.locals.add(node.name)
        if node.type:
            self.visit(node.type)
        for statement in node.body:
            self.visit(statement)


class _ScopePlanner(ast.NodeVisitor):
    """Build per-function binding tables and stable mapping metadata."""

    def __init__(self, token: str) -> None:
        self.token = token
        self.scopes: Dict[int, ScopeInfo] = {}
        self.mapping: Dict[str, Dict[str, str]] = {}
        self._function_names: List[str] = []
        self._class_names: List[str] = []
        self._counter = 0

    def _qualified_name(self, name: str) -> str:
        parts = [*self._class_names, *self._function_names, name]
        return ".".join(part for part in parts if part)

    def _plan(self, node: ast.AST, name: str) -> None:
        collector = _BindingCollector(node)
        local_names, global_names, blocked_names = collector.collect()

        arguments = getattr(node, "args", None)
        if arguments is not None:
            parameter_names: Set[str] = set()
            parameter_names.update(arg.arg for arg in arguments.posonlyargs)
            parameter_names.update(arg.arg for arg in arguments.args)
            parameter_names.update(arg.arg for arg in arguments.kwonlyargs)
            if arguments.vararg:
                parameter_names.add(arguments.vararg.arg)
            if arguments.kwarg:
                parameter_names.add(arguments.kwarg.arg)
        else:
            parameter_names = set()

        local_names.difference_update(global_names)
        blocked = parameter_names | {"_", "__class__"}
        renameable = sorted(
            item for item in local_names
            if item not in blocked and item not in blocked_names and not item.startswith("__")
        )

        qualified = f"{self._qualified_name(name)}@{getattr(node, 'lineno', 0)}"
        generated: Dict[str, str] = {}
        for original in renameable:
            replacement = f"_sb_{self.token}_{self._counter:x}"
            self._counter += 1
            generated[original] = replacement

        info = ScopeInfo(
            node=node,
            qualified_name=qualified,
            local_names=local_names | parameter_names,
            global_names=global_names,
            mapping=generated,
        )
        self.scopes[id(node)] = info
        if generated:
            self.mapping[qualified] = dict(generated)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._plan(node, node.name)
        self._function_names.append(node.name)
        for statement in node.body:
            self.visit(statement)
        self._function_names.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._plan(node, node.name)
        self._function_names.append(node.name)
        for statement in node.body:
            self.visit(statement)
        self._function_names.pop()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._class_names.append(node.name)
        for statement in node.body:
            self.visit(statement)
        self._class_names.pop()


class _LocalRenamer(ast.NodeTransformer):
    """Rename local names while respecting nested function scopes."""

    def __init__(self, scopes: Dict[int, ScopeInfo]) -> None:
        self.scopes = scopes
        self.stack: List[ScopeInfo] = []

    def _resolve(self, name: str) -> str:
        for scope in reversed(self.stack):
            if name in scope.global_names:
                return name
            if name in scope.local_names:
                return scope.mapping.get(name, name)
        return name

    def visit_Name(self, node: ast.Name) -> ast.AST:
        node.id = self._resolve(node.id)
        return node

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> ast.AST:
        if node.type:
            node.type = self.visit(node.type)
        if node.name:
            node.name = self._resolve(node.name)
        node.body = [self.visit(item) for item in node.body]
        return node

    def _visit_function(self, node: ast.AST) -> ast.AST:
        # Defaults, decorators, and annotations execute in the enclosing scope.
        node.decorator_list = [self.visit(item) for item in node.decorator_list]
        node.args = self.visit(node.args)
        if getattr(node, "returns", None) is not None:
            node.returns = self.visit(node.returns)

        scope = self.scopes.get(id(node))
        if scope is None:
            node.body = [self.visit(item) for item in node.body]
            return node

        self.stack.append(scope)
        node.body = [self.visit(item) for item in node.body]
        self.stack.pop()
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        return self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> ast.AST:
        return self._visit_function(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> ast.AST:
        node.decorator_list = [self.visit(item) for item in node.decorator_list]
        node.bases = [self.visit(item) for item in node.bases]
        node.keywords = [self.visit(item) for item in node.keywords]
        # Class-body names are not function-local names. Nested methods are
        # still visited and get their own independent function scopes.
        node.body = [self.visit(item) for item in node.body]
        return node


def _docstring_nodes(tree: ast.AST) -> Set[int]:
    found: Set[int] = set()
    docstring_scopes = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    for node in ast.walk(tree):
        if isinstance(node, docstring_scopes) and node.body:
            first = node.body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                found.add(id(first.value))
    return found


def _pattern_constant_nodes(tree: ast.AST) -> Set[int]:
    found: Set[int] = set()
    match_type = getattr(ast, "Match", None)
    if match_type is None:
        return found
    for node in ast.walk(tree):
        if isinstance(node, match_type):
            for case in node.cases:
                for child in ast.walk(case.pattern):
                    if isinstance(child, ast.Constant):
                        found.add(id(child))
    return found


def _fstring_constant_nodes(tree: ast.AST) -> Set[int]:
    """Return literal text fragments that must remain constants inside f-strings."""
    found: Set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            for child in ast.walk(node):
                if isinstance(child, ast.Constant) and type(child.value) is str:
                    found.add(id(child))
    return found


def _has_future_annotations(tree: ast.Module) -> bool:
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module == "__future__":
            if any(alias.name == "annotations" for alias in node.names):
                return True
    return False


class _StringEncoder(ast.NodeTransformer):
    """Replace string literals with calls to a tiny XOR decoding helper."""

    def __init__(self, helper_name: str, protected_ids: Set[int]) -> None:
        self.helper_name = helper_name
        self.protected_ids = protected_ids
        self.used = False

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        if id(node) in self.protected_ids or type(node.value) is not str:
            return node

        try:
            raw = node.value.encode("utf-8", "surrogatepass")
        except UnicodeEncodeError:
            return node

        key = secrets.randbelow(254) + 1
        encoded = tuple(byte ^ key for byte in raw)
        call = ast.Call(
            func=ast.Name(id=self.helper_name, ctx=ast.Load()),
            args=[
                ast.Tuple(
                    elts=[ast.Constant(value=value) for value in encoded],
                    ctx=ast.Load(),
                ),
                ast.Constant(value=key),
            ],
            keywords=[],
        )
        self.used = True
        return ast.copy_location(call, node)


def _unique_identifier(tree: ast.AST, prefix: str) -> str:
    names: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.arg):
            names.add(node.arg)

    while True:
        candidate = f"{prefix}_{secrets.token_hex(4)}"
        if candidate not in names:
            return candidate


def _insert_string_helper(tree: ast.Module, helper_name: str) -> None:
    helper_source = (
        f"def {helper_name}(data, key, _bytes=bytes):\n"
        "    return _bytes((item ^ key for item in data)).decode("
        "'utf-8', 'surrogatepass')\n"
    )
    helper_node = ast.parse(helper_source).body[0]
    index = 0

    if tree.body and isinstance(tree.body[0], ast.Expr):
        value = tree.body[0].value
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            index = 1

    while index < len(tree.body):
        node = tree.body[index]
        if isinstance(node, ast.ImportFrom) and node.module == "__future__":
            index += 1
        else:
            break

    tree.body.insert(index, helper_node)


@dataclass(frozen=True)
class TransformOutput:
    """Internal transformation result."""

    code: str
    mapping: Dict[str, Dict[str, str]]
    warnings: Tuple[str, ...]


def transform_source(
    source: str,
    *,
    rename_locals: bool = True,
    encode_strings: bool = False,
    filename: str = "<string>",
) -> TransformOutput:
    """Transform one Python source string and validate the generated result."""

    try:
        tree = ast.parse(source, filename=filename, type_comments=True)
    except (SyntaxError, ValueError, TypeError) as exc:
        raise ValueError(f"Unable to parse {filename}: {exc}") from exc

    warnings: List[str] = []
    mapping: Dict[str, Dict[str, str]] = {}

    if rename_locals:
        inspector = _SafetyInspector()
        inspector.visit(tree)
        if inspector.reasons:
            reasons = ", ".join(inspector.reasons)
            warnings.append(
                "Local renaming was disabled for this file because it contains "
                f"scope-sensitive features: {reasons}."
            )
        else:
            token = secrets.token_hex(3)
            planner = _ScopePlanner(token)
            planner.visit(tree)
            renamer = _LocalRenamer(planner.scopes)
            tree = renamer.visit(tree)
            mapping = planner.mapping

    if encode_strings:
        if _has_future_annotations(tree):
            warnings.append(
                "String transformation was skipped because "
                "'from __future__ import annotations' is present."
            )
        else:
            helper_name = _unique_identifier(tree, "_sb_decode")
            protected = (
                _docstring_nodes(tree)
                | _pattern_constant_nodes(tree)
                | _fstring_constant_nodes(tree)
            )
            encoder = _StringEncoder(helper_name, protected)
            tree = encoder.visit(tree)
            if encoder.used:
                _insert_string_helper(tree, helper_name)

    ast.fix_missing_locations(tree)
    try:
        output = ast.unparse(tree).rstrip() + "\n"
        compile(output, filename, "exec")
    except (SyntaxError, ValueError, TypeError) as exc:
        raise ValueError(f"Generated output failed validation for {filename}: {exc}") from exc

    if source.startswith("#!"):
        first_line = source.splitlines()[0]
        if not output.startswith(first_line):
            output = first_line + "\n" + output

    return TransformOutput(
        code=output,
        mapping=mapping,
        warnings=tuple(warnings),
    )
