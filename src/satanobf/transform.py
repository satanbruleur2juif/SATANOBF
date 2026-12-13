"""AST-based source transformations for SATANOBF.

Only syntax-preserving transformations are enabled by default. Local renaming
is conservatively skipped when dynamic scope or unsupported binding constructs
are detected. XOR encoding is a readability barrier, not cryptographic security.
"""
from __future__ import annotations

import ast
import secrets
from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple

_DYNAMIC_SCOPE_CALLS = {"eval", "exec", "locals", "globals", "vars"}


@dataclass
class ScopeInfo:
    node: ast.AST
    qualified_name: str
    local_names: Set[str] = field(default_factory=set)
    global_names: Set[str] = field(default_factory=set)
    mapping: Dict[str, str] = field(default_factory=dict)


class _SafetyInspector(ast.NodeVisitor):
    """Find syntax for which the local-name pass cannot prove safety."""

    def __init__(self) -> None:
        self.reasons: List[str] = []
        self.function_depth = 0

    def add(self, reason: str) -> None:
        if reason not in self.reasons:
            self.reasons.append(reason)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self.add("lambda expressions")
        self.generic_visit(node)

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self.add("comprehensions")
        self.generic_visit(node)

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self.add("comprehensions")
        self.generic_visit(node)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self.add("comprehensions")
        self.generic_visit(node)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self.add("comprehensions")
        self.generic_visit(node)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.add("assignment expressions")
        self.generic_visit(node)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        self.add("nonlocal declarations")

    def visit_Match(self, node: ast.AST) -> None:
        self.add("structural pattern matching")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Name) and node.func.id in _DYNAMIC_SCOPE_CALLS:
            self.add(f"dynamic scope access ({node.func.id})")
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr in {
            "_getframe", "currentframe", "f_locals", "f_globals",
            "co_varnames", "co_freevars", "co_cellvars",
        }:
            self.add("frame or code-object introspection")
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
            self.add("a class defined inside a function")
        self.generic_visit(node)


class _BindingCollector(ast.NodeVisitor):
    """Collect bindings in one function, excluding nested scopes."""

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
            name = alias.asname or alias.name.split(".", 1)[0]
            self.locals.add(name)
            self.blocked.add(name)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            if alias.name != "*":
                name = alias.asname or alias.name
                self.locals.add(name)
                self.blocked.add(name)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self.locals.add(node.name)
        if node.type:
            self.visit(node.type)
        for statement in node.body:
            self.visit(statement)


class _ScopePlanner(ast.NodeVisitor):
    def __init__(self, token: str) -> None:
        self.token = token
        self.scopes: Dict[int, ScopeInfo] = {}
        self.mapping: Dict[str, Dict[str, str]] = {}
        self.function_names: List[str] = []
        self.class_names: List[str] = []
        self.counter = 0

    def _plan(self, node: ast.AST, name: str) -> None:
        collector = _BindingCollector(node)
        local_names, global_names, blocked_names = collector.collect()
        args = getattr(node, "args", None)
        parameters: Set[str] = set()
        if args is not None:
            parameters.update(x.arg for x in args.posonlyargs)
            parameters.update(x.arg for x in args.args)
            parameters.update(x.arg for x in args.kwonlyargs)
            if args.vararg:
                parameters.add(args.vararg.arg)
            if args.kwarg:
                parameters.add(args.kwarg.arg)
        local_names.difference_update(global_names)
        reserved = parameters | {"_", "__class__"}
        renameable = sorted(
            x for x in local_names
            if x not in reserved and x not in blocked_names and not x.startswith("__")
        )
        parts = [*self.class_names, *self.function_names, name]
        qualified = ".".join(parts) + f"@{getattr(node, 'lineno', 0)}"
        generated: Dict[str, str] = {}
        for original in renameable:
            generated[original] = f"_sb_{self.token}_{self.counter:x}"
            self.counter += 1
        info = ScopeInfo(node, qualified, local_names | parameters, global_names, generated)
        self.scopes[id(node)] = info
        if generated:
            self.mapping[qualified] = dict(generated)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._plan(node, node.name)
        self.function_names.append(node.name)
        for statement in node.body:
            self.visit(statement)
        self.function_names.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._plan(node, node.name)
        self.function_names.append(node.name)
        for statement in node.body:
            self.visit(statement)
        self.function_names.pop()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.class_names.append(node.name)
        for statement in node.body:
            self.visit(statement)
        self.class_names.pop()


class _LocalRenamer(ast.NodeTransformer):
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
        node.body = [self.visit(x) for x in node.body]
        return node

    def _visit_function(self, node: ast.AST) -> ast.AST:
        node.decorator_list = [self.visit(x) for x in node.decorator_list]
        node.args = self.visit(node.args)
        if getattr(node, "returns", None) is not None:
            node.returns = self.visit(node.returns)
        scope = self.scopes.get(id(node))
        if scope is None:
            node.body = [self.visit(x) for x in node.body]
            return node
        self.stack.append(scope)
        node.body = [self.visit(x) for x in node.body]
        self.stack.pop()
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        return self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> ast.AST:
        return self._visit_function(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> ast.AST:
        node.decorator_list = [self.visit(x) for x in node.decorator_list]
        node.bases = [self.visit(x) for x in node.bases]
        node.keywords = [self.visit(x) for x in node.keywords]
        node.body = [self.visit(x) for x in node.body]
        return node


def _docstring_nodes(tree: ast.AST) -> Set[int]:
    protected: Set[int] = set()
    scopes = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    for node in ast.walk(tree):
        if isinstance(node, scopes) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                if type(first.value.value) is str:
                    protected.add(id(first.value))
    return protected


def _pattern_constant_nodes(tree: ast.AST) -> Set[int]:
    protected: Set[int] = set()
    match_type = getattr(ast, "Match", None)
    if match_type is not None:
        for node in ast.walk(tree):
            if isinstance(node, match_type):
                for case in node.cases:
                    for child in ast.walk(case.pattern):
                        if isinstance(child, ast.Constant):
                            protected.add(id(child))
    return protected


def _fstring_constant_nodes(tree: ast.AST) -> Set[int]:
    protected: Set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            for child in ast.walk(node):
                if isinstance(child, ast.Constant) and type(child.value) is str:
                    protected.add(id(child))
    return protected


def _annotation_constant_nodes(tree: ast.AST) -> Set[int]:
    """Find constants inside annotations, which future annotations stringify."""
    protected: Set[int] = set()
    roots: List[ast.AST] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.AnnAssign):
            roots.append(node.annotation)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.returns is not None:
                roots.append(node.returns)
            arguments = [
                *node.args.posonlyargs,
                *node.args.args,
                *node.args.kwonlyargs,
            ]
            if node.args.vararg is not None:
                arguments.append(node.args.vararg)
            if node.args.kwarg is not None:
                arguments.append(node.args.kwarg)
            roots.extend(arg.annotation for arg in arguments if arg.annotation is not None)
    for root in roots:
        for child in ast.walk(root):
            if isinstance(child, ast.Constant):
                protected.add(id(child))
    return protected


def _has_future_annotations(tree: ast.Module) -> bool:
    return any(
        isinstance(node, ast.ImportFrom)
        and node.module == "__future__"
        and any(alias.name == "annotations" for alias in node.names)
        for node in tree.body
    )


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


class _StringEncoder(ast.NodeTransformer):
    def __init__(self, helper: str, protected: Set[int], rounds: int) -> None:
        self.helper = helper
        self.protected = protected
        self.rounds = rounds
        self.used = False

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        if id(node) in self.protected or type(node.value) is not str:
            return node
        raw = node.value.encode("utf-8", "surrogatepass")
        keys = [secrets.randbelow(254) + 1 for _ in range(self.rounds)]
        encoded = raw
        for key in keys:
            encoded = bytes(byte ^ key for byte in encoded)
        call = ast.Call(
            func=ast.Name(id=self.helper, ctx=ast.Load()),
            args=[
                ast.Tuple(elts=[ast.Constant(value=b) for b in encoded], ctx=ast.Load()),
                ast.Tuple(elts=[ast.Constant(value=k) for k in keys], ctx=ast.Load()),
            ],
            keywords=[],
        )
        self.used = True
        return ast.copy_location(call, node)


class _IntegerEncoder(ast.NodeTransformer):
    def __init__(self, helper: str, protected: Set[int], rounds: int) -> None:
        self.helper = helper
        self.protected = protected
        self.rounds = rounds
        self.used = False

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        if id(node) in self.protected or type(node.value) is not int:
            return node
        width = max(1, (node.value.bit_length() + 7) // 8)
        raw = node.value.to_bytes(width, "big", signed=False)
        keys = [secrets.randbelow(254) + 1 for _ in range(self.rounds)]
        encoded = raw
        for key in keys:
            encoded = bytes(byte ^ key for byte in encoded)
        call = ast.Call(
            func=ast.Name(id=self.helper, ctx=ast.Load()),
            args=[
                ast.Tuple(elts=[ast.Constant(value=b) for b in encoded], ctx=ast.Load()),
                ast.Tuple(elts=[ast.Constant(value=k) for k in keys], ctx=ast.Load()),
            ],
            keywords=[],
        )
        self.used = True
        return ast.copy_location(call, node)


def _insert_helpers(tree: ast.Module, helper_sources: List[str]) -> None:
    nodes: List[ast.stmt] = []
    for source in helper_sources:
        nodes.extend(ast.parse(source).body)
    index = 0
    if tree.body and isinstance(tree.body[0], ast.Expr):
        value = tree.body[0].value
        if isinstance(value, ast.Constant) and type(value.value) is str:
            index = 1
    while index < len(tree.body):
        node = tree.body[index]
        if isinstance(node, ast.ImportFrom) and node.module == "__future__":
            index += 1
        else:
            break
    tree.body[index:index] = nodes


@dataclass(frozen=True)
class TransformOutput:
    code: str
    mapping: Dict[str, Dict[str, str]]
    warnings: Tuple[str, ...]


def transform_source(
    source: str,
    *,
    rename_locals: bool = True,
    encode_strings: bool = False,
    encode_numbers: bool = False,
    encoding_rounds: int = 1,
    filename: str = "<string>",
) -> TransformOutput:
    if not 1 <= encoding_rounds <= 3:
        raise ValueError("encoding_rounds must be between 1 and 3")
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
            warnings.append(
                "Local renaming was skipped for safety because this file uses: "
                + ", ".join(inspector.reasons)
                + ". String and integer transformations can still run."
            )
        else:
            planner = _ScopePlanner(secrets.token_hex(3))
            planner.visit(tree)
            tree = _LocalRenamer(planner.scopes).visit(tree)
            mapping = planner.mapping

    helpers: List[str] = []
    if encode_strings:
        if _has_future_annotations(tree):
            warnings.append(
                "String encoding was skipped because 'from __future__ import annotations' is present."
            )
        else:
            helper = _unique_identifier(tree, "_sb_text")
            protected = _docstring_nodes(tree) | _pattern_constant_nodes(tree) | _fstring_constant_nodes(tree)
            encoder = _StringEncoder(helper, protected, encoding_rounds)
            tree = encoder.visit(tree)
            if encoder.used:
                helpers.append(
                    f"def {helper}(data, keys, _bytes=bytes):\n"
                    "    for key in reversed(keys):\n"
                    "        data = _bytes((item ^ key for item in data))\n"
                    "    return data.decode('utf-8', 'surrogatepass')\n"
                )

    if encode_numbers:
        helper = _unique_identifier(tree, "_sb_number")
        protected = _pattern_constant_nodes(tree)
        if _has_future_annotations(tree):
            protected |= _annotation_constant_nodes(tree)
        encoder = _IntegerEncoder(helper, protected, encoding_rounds)
        tree = encoder.visit(tree)
        if encoder.used:
            helpers.append(
                f"def {helper}(data, keys, _bytes=bytes, _int=int):\n"
                "    for key in reversed(keys):\n"
                "        data = _bytes((item ^ key for item in data))\n"
                "    return _int.from_bytes(data, 'big')\n"
            )

    if helpers:
        _insert_helpers(tree, helpers)
    ast.fix_missing_locations(tree)
    try:
        output = ast.unparse(tree).rstrip() + "\n"
        compile(output, filename, "exec")
    except (SyntaxError, ValueError, TypeError) as exc:
        raise ValueError(f"Generated output failed validation for {filename}: {exc}") from exc

    if source.startswith("#!"):
        shebang = source.splitlines()[0]
        if not output.startswith(shebang):
            output = shebang + "\n" + output
    return TransformOutput(output, mapping, tuple(warnings))
