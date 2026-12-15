"""SVM2 compiler and self-contained loader generation.

SVM2 is a small, versioned instruction set interpreted by the native _satanobf_vm2
extension. It deliberately supports a documented Python subset rather than
serializing CPython code objects.
"""
from __future__ import annotations

import ast
import json
import secrets
import zlib
from dataclasses import dataclass
from typing import Any, Optional

from .vm import _base512_encode
from .version import SVM2_FORMAT_VERSION

MAGIC = b"SOBF2VM!"
PASSWORD_MAGIC = b"SOBF2PW1"
MAX_SOURCE_SIZE = 8 * 1024 * 1024
MAX_COMPRESSED_SIZE = 16 * 1024 * 1024

OPS = {
    "CONST": 0, "LOAD": 1, "STORE": 2, "POP": 3, "DUP": 4,
    "BINARY": 5, "UNARY": 6, "COMPARE": 7, "GET_ATTR": 8,
    "GET_ITEM": 9, "BUILD_LIST": 10, "BUILD_TUPLE": 11,
    "BUILD_DICT": 12, "CALL": 13, "JUMP": 14, "JUMP_FALSE": 15,
    "JUMP_TRUE": 16, "GET_ITER": 17, "FOR_ITER": 18, "IMPORT": 19,
    "IMPORT_FROM": 20, "MAKE_FUNCTION": 21, "RETURN": 22,
    "UNPACK": 23, "FORMAT": 24, "BUILD_STRING": 25, "DELETE": 26,
    "BUILD_SLICE": 27, "BUILD_SET": 28, "STORE_ATTR": 29, "STORE_ITEM": 30,
    "SETUP_EXCEPT": 31, "POP_EXCEPT": 32, "MATCH_EXCEPT": 33,
    "LOAD_EXCEPT": 34, "CLEAR_EXCEPT": 35, "RERAISE": 36,
    "MAKE_CLASS": 37, "RAISE": 38,
}

_BINOPS = {
    ast.Add: "Add", ast.Sub: "Sub", ast.Mult: "Mult",
    ast.Div: "Div", ast.FloorDiv: "FloorDiv", ast.Mod: "Mod",
    ast.Pow: "Pow", ast.BitAnd: "BitAnd", ast.BitOr: "BitOr",
    ast.BitXor: "BitXor", ast.LShift: "LShift", ast.RShift: "RShift",
    ast.MatMult: "MatMult",
}
_UNARY = {ast.UAdd: "UAdd", ast.USub: "USub", ast.Not: "Not", ast.Invert: "Invert"}
_COMPARE = {
    ast.Eq: "Eq", ast.NotEq: "NotEq", ast.Lt: "Lt", ast.LtE: "LtE",
    ast.Gt: "Gt", ast.GtE: "GtE", ast.Is: "Is", ast.IsNot: "IsNot",
    ast.In: "In", ast.NotIn: "NotIn",
}


class VM2CompileError(ValueError):
    """Raised when source uses a Python feature outside the SVM2 subset."""


class _ScopeCollector(ast.NodeVisitor):
    def __init__(self) -> None:
        self.bound: set[str] = set()
        self.loaded: set[str] = set()

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            self.loaded.add(node.id)
        elif isinstance(node.ctx, (ast.Store, ast.Del)):
            self.bound.add(node.id)

    def visit_arg(self, node: ast.arg) -> None:
        self.bound.add(node.arg)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.bound.add(node.name)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.bound.add(node.name)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.bound.add(node.name)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        return

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.bound.add(alias.asname or alias.name.split('.', 1)[0])

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            if alias.name != '*':
                self.bound.add(alias.asname or alias.name)


class _NestedFunctionCollector(ast.NodeVisitor):
    def __init__(self) -> None:
        self.functions: list[ast.FunctionDef] = []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.functions.append(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        return


def _scope_free_names(
    statements: list[ast.stmt], parameters: tuple[str, ...] = ()
) -> set[str]:
    scope = _ScopeCollector()
    for parameter in parameters:
        scope.bound.add(parameter)
    for statement in statements:
        scope.visit(statement)

    free_names = scope.loaded - scope.bound
    nested = _NestedFunctionCollector()
    for statement in statements:
        nested.visit(statement)
    for function in nested.functions:
        nested_parameters = tuple(argument.arg for argument in function.args.args)
        free_names.update(_scope_free_names(function.body, nested_parameters) - scope.bound)
    return free_names


def _constant(value: Any) -> Any:
    if isinstance(value, bytes):
        return {"$bytes": value.hex()}
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    raise VM2CompileError(f"SVM2 does not support constant type: {type(value).__name__}")


@dataclass
class _Loop:
    continue_target: int
    breaks: list[int]
    exception_depth: int = 0


class _Compiler:
    def __init__(
        self,
        *,
        function: bool = False,
        class_scope: bool = False,
        parameters: tuple[str, ...] = (),
    ) -> None:
        self.function = function
        self.class_scope = class_scope
        self.parameters = parameters
        self.code: list[list[Any]] = []
        self.loops: list[_Loop] = []
        self.exception_depth = 0
        # Every module/function/class scope gets its own bytecode opcode key.
        self.opcode_key = secrets.randbelow(255) + 1

    def emit(self, opname: str, argument: Any = None) -> int:
        self.code.append([OPS[opname], argument])
        return len(self.code) - 1

    def patch(self, instruction: int, target: int) -> None:
        self.code[instruction][1] = target

    def compile(self, statements: list[ast.stmt]) -> dict[str, Any]:
        for statement in statements:
            self.statement(statement)
        if self.function:
            self.emit("CONST", None)
            self.emit("RETURN")
        else:
            self.emit("CONST", None)
            self.emit("RETURN")
        local_names: list[str] = []
        if self.function or self.class_scope:
            scope = _ScopeCollector()
            for parameter in self.parameters:
                scope.bound.add(parameter)
            for statement in statements:
                scope.visit(statement)
            local_names = sorted(scope.bound)
        encoded_code = [
            [opcode ^ self.opcode_key, argument]
            for opcode, argument in self.code
        ]
        return {
            "version": SVM2_FORMAT_VERSION,
            "scope": "class" if self.class_scope else ("function" if self.function else "module"),
            "params": list(self.parameters),
            "locals": local_names,
            "opcode_key": self.opcode_key,
            "code": encoded_code,
        }

    def fail(self, node: ast.AST, reason: str) -> None:
        line = getattr(node, "lineno", 0)
        column = getattr(node, "col_offset", 0) + 1
        raise VM2CompileError(f"{reason} (line {line}, column {column})")

    def expression(self, node: ast.expr) -> None:
        if isinstance(node, ast.Constant):
            self.emit("CONST", _constant(node.value))
        elif isinstance(node, ast.Name):
            if not isinstance(node.ctx, ast.Load):
                self.fail(node, "Name context is not supported here")
            self.emit("LOAD", node.id)
        elif isinstance(node, ast.BinOp) and type(node.op) in _BINOPS:
            self.expression(node.left)
            self.expression(node.right)
            self.emit("BINARY", _BINOPS[type(node.op)])
        elif isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY:
            self.expression(node.operand)
            self.emit("UNARY", _UNARY[type(node.op)])
        elif isinstance(node, ast.BoolOp):
            if not node.values:
                self.fail(node, "Empty boolean expression")
            jumps: list[int] = []
            for value in node.values[:-1]:
                self.expression(value)
                self.emit("DUP")
                jumps.append(self.emit(
                    "JUMP_FALSE" if isinstance(node.op, ast.And) else "JUMP_TRUE", 0
                ))
                self.emit("POP")
            self.expression(node.values[-1])
            end = len(self.code)
            for jump in jumps:
                self.patch(jump, end)
        elif isinstance(node, ast.Compare):
            if len(node.ops) != 1 or len(node.comparators) != 1:
                self.fail(node, "Chained comparisons are not supported yet")
            operation = _COMPARE.get(type(node.ops[0]))
            if operation is None:
                self.fail(node, "Comparison operator is not supported")
            self.expression(node.left)
            self.expression(node.comparators[0])
            self.emit("COMPARE", operation)
        elif isinstance(node, ast.Attribute):
            self.expression(node.value)
            self.emit("GET_ATTR", node.attr)
        elif isinstance(node, ast.Subscript):
            self.expression(node.value)
            if isinstance(node.slice, ast.Slice):
                self.slice_expression(node.slice)
            else:
                self.expression(node.slice)
            self.emit("GET_ITEM")
        elif isinstance(node, ast.List):
            for item in node.elts:
                self.expression(item)
            self.emit("BUILD_LIST", len(node.elts))
        elif isinstance(node, ast.Tuple):
            for item in node.elts:
                self.expression(item)
            self.emit("BUILD_TUPLE", len(node.elts))
        elif isinstance(node, ast.Set):
            for item in node.elts:
                self.expression(item)
            self.emit("BUILD_SET", len(node.elts))
        elif isinstance(node, ast.Dict):
            if any(key is None for key in node.keys):
                self.fail(node, "Dictionary unpacking is not supported yet")
            for key, value in zip(node.keys, node.values):
                self.expression(key)
                self.expression(value)
            self.emit("BUILD_DICT", len(node.keys))
        elif isinstance(node, ast.Call):
            if any(isinstance(arg, ast.Starred) for arg in node.args):
                self.fail(node, "Starred call arguments are not supported yet")
            if any(keyword.arg is None for keyword in node.keywords):
                self.fail(node, "Keyword unpacking is not supported yet")
            self.expression(node.func)
            for arg in node.args:
                self.expression(arg)
            keyword_names = []
            for keyword in node.keywords:
                self.expression(keyword.value)
                keyword_names.append(keyword.arg)
            self.emit("CALL", [len(node.args), keyword_names])
        elif isinstance(node, ast.IfExp):
            self.expression(node.test)
            jump_else = self.emit("JUMP_FALSE", 0)
            self.expression(node.body)
            jump_end = self.emit("JUMP", 0)
            self.patch(jump_else, len(self.code))
            self.expression(node.orelse)
            self.patch(jump_end, len(self.code))
        elif isinstance(node, ast.JoinedStr):
            for value in node.values:
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    self.emit("CONST", value.value)
                elif isinstance(value, ast.FormattedValue):
                    self.expression(value.value)
                    has_spec = value.format_spec is not None
                    if has_spec:
                        self.expression(value.format_spec)
                    self.emit("FORMAT", [value.conversion, has_spec])
                else:
                    self.fail(value, "This f-string expression is not supported")
            self.emit("BUILD_STRING", len(node.values))
        elif isinstance(node, ast.Slice):
            self.slice_expression(node)
        else:
            self.fail(node, f"Unsupported expression: {type(node).__name__}")

    def slice_expression(self, node: ast.Slice) -> None:
        if node.lower is None:
            self.emit("CONST", None)
        else:
            self.expression(node.lower)
        if node.upper is None:
            self.emit("CONST", None)
        else:
            self.expression(node.upper)
        if node.step is None:
            self.emit("CONST", None)
            self.emit("BUILD_SLICE", 3)
        else:
            self.expression(node.step)
            self.emit("BUILD_SLICE", 3)

    def store_target(self, target: ast.expr) -> None:
        if isinstance(target, ast.Name):
            self.emit("STORE", target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            self.emit("UNPACK", len(target.elts))
            for item in target.elts:
                self.store_target(item)
        elif isinstance(target, ast.Attribute):
            self.expression(target.value)
            self.emit("STORE_ATTR", target.attr)
        elif isinstance(target, ast.Subscript):
            self.expression(target.value)
            if isinstance(target.slice, ast.Slice):
                self.slice_expression(target.slice)
            else:
                self.expression(target.slice)
            self.emit("STORE_ITEM")
        else:
            self.fail(target, "Unsupported assignment target")

    def statement(self, node: ast.stmt) -> None:
        if isinstance(node, ast.Expr):
            self.expression(node.value)
            self.emit("POP")
        elif isinstance(node, ast.Assign):
            self.expression(node.value)
            for target in node.targets[:-1]:
                self.emit("DUP")
                self.store_target(target)
            self.store_target(node.targets[-1])
        elif isinstance(node, ast.AnnAssign):
            self.fail(node, "Annotated assignments are not supported by SVM2 yet")
        elif isinstance(node, ast.AugAssign):
            if not isinstance(node.target, ast.Name) or type(node.op) not in _BINOPS:
                self.fail(node, "Augmented assignment currently supports simple names only")
            self.emit("LOAD", node.target.id)
            self.expression(node.value)
            self.emit("BINARY", _BINOPS[type(node.op)])
            self.emit("STORE", node.target.id)
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                if not isinstance(target, ast.Name):
                    self.fail(target, "Only name deletion is supported")
                self.emit("DELETE", target.id)
        elif isinstance(node, ast.If):
            self.expression(node.test)
            jump_else = self.emit("JUMP_FALSE", 0)
            for child in node.body:
                self.statement(child)
            if node.orelse:
                jump_end = self.emit("JUMP", 0)
                self.patch(jump_else, len(self.code))
                for child in node.orelse:
                    self.statement(child)
                self.patch(jump_end, len(self.code))
            else:
                self.patch(jump_else, len(self.code))
        elif isinstance(node, ast.While):
            head = len(self.code)
            self.expression(node.test)
            jump_end = self.emit("JUMP_FALSE", 0)
            loop = _Loop(head, [], self.exception_depth)
            self.loops.append(loop)
            for child in node.body:
                self.statement(child)
            self.emit("JUMP", head)
            natural_end = len(self.code)
            self.patch(jump_end, natural_end)
            self.loops.pop()
            for child in node.orelse:
                self.statement(child)
            after_else = len(self.code)
            for jump in loop.breaks:
                self.patch(jump, after_else)
        elif isinstance(node, ast.For):
            if node.type_comment:
                pass
            self.expression(node.iter)
            self.emit("GET_ITER")
            head = len(self.code)
            jump_end = self.emit("FOR_ITER", 0)
            self.store_target(node.target)
            loop = _Loop(head, [], self.exception_depth)
            self.loops.append(loop)
            for child in node.body:
                self.statement(child)
            self.emit("JUMP", head)
            natural_end = len(self.code)
            self.patch(jump_end, natural_end)
            self.loops.pop()
            for child in node.orelse:
                self.statement(child)
            after_else = len(self.code)
            if loop.breaks:
                skip_cleanup = self.emit("JUMP", 0)
                cleanup = len(self.code)
                self.emit("POP")
                self.patch(skip_cleanup, len(self.code))
                for jump in loop.breaks:
                    self.patch(jump, cleanup)
        elif isinstance(node, ast.Try):
            if node.finalbody:
                self.fail(node, "try/finally is not supported by SVM2 yet")
            if not node.handlers:
                self.fail(node, "try statements require at least one except handler")
            setup = self.emit("SETUP_EXCEPT", 0)
            self.exception_depth += 1
            for child in node.body:
                self.statement(child)
            self.emit("POP_EXCEPT")
            self.exception_depth -= 1
            for child in node.orelse:
                self.statement(child)
            normal_exit = self.emit("JUMP", 0)
            self.patch(setup, len(self.code))

            handler_exits: list[int] = []
            has_bare_handler = False
            for handler in node.handlers:
                skip_handler = None
                if handler.type is not None:
                    self.expression(handler.type)
                    self.emit("MATCH_EXCEPT")
                    skip_handler = self.emit("JUMP_FALSE", 0)
                else:
                    has_bare_handler = True

                self.emit("LOAD_EXCEPT")
                if handler.name:
                    self.emit("STORE", handler.name)
                else:
                    self.emit("POP")
                for child in handler.body:
                    self.statement(child)
                if handler.name:
                    self.emit("DELETE", handler.name)
                self.emit("CLEAR_EXCEPT")
                handler_exits.append(self.emit("JUMP", 0))
                if skip_handler is not None:
                    self.patch(skip_handler, len(self.code))

            if not has_bare_handler:
                self.emit("RERAISE")
            after_handlers = len(self.code)
            self.patch(normal_exit, after_handlers)
            for jump in handler_exits:
                self.patch(jump, after_handlers)
        elif isinstance(node, ast.Break):
            if not self.loops:
                self.fail(node, "break used outside a loop")
            loop = self.loops[-1]
            for _ in range(self.exception_depth - loop.exception_depth):
                self.emit("POP_EXCEPT")
            loop.breaks.append(self.emit("JUMP", 0))
        elif isinstance(node, ast.Continue):
            if not self.loops:
                self.fail(node, "continue used outside a loop")
            loop = self.loops[-1]
            for _ in range(self.exception_depth - loop.exception_depth):
                self.emit("POP_EXCEPT")
            self.emit("JUMP", loop.continue_target)
        elif isinstance(node, ast.Return):
            if not self.function:
                self.fail(node, "return is only valid inside a function")
            if node.value is None:
                self.emit("CONST", None)
            else:
                self.expression(node.value)
            self.emit("RETURN")
        elif isinstance(node, ast.Raise):
            if node.cause is not None:
                self.fail(node, "raise from cause is not supported by SVM2 yet")
            if node.exc is None:
                self.emit("RERAISE")
            else:
                self.expression(node.exc)
                self.emit("RAISE")
        elif isinstance(node, ast.FunctionDef):
            self.function_definition(node)
        elif isinstance(node, ast.ClassDef):
            self.class_definition(node)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                bind_name = alias.asname or alias.name.split(".", 1)[0]
                self.emit("IMPORT", [alias.name, bind_name, not bool(alias.asname)])
        elif isinstance(node, ast.ImportFrom):
            if node.module == "__future__":
                self.fail(node, "Future imports are not supported by SVM2 yet")
            if node.level or not node.module:
                self.fail(node, "Relative imports are not supported by SVM2 yet")
            for alias in node.names:
                if alias.name == "*":
                    self.fail(node, "Wildcard imports are not supported by SVM2")
                self.emit("IMPORT_FROM", [node.module, alias.name, alias.asname or alias.name])
        elif isinstance(node, ast.Pass):
            return
        elif isinstance(node, ast.Assert):
            self.fail(node, "assert statements are not supported in this SVM2 release")
        else:
            self.fail(node, f"Unsupported statement: {type(node).__name__}")

    def function_definition(self, node: ast.FunctionDef) -> None:
        if node.decorator_list:
            self.fail(node, "Decorators are not supported by SVM2 yet")
        if node.returns is not None or any(arg.annotation is not None for arg in node.args.args):
            self.fail(node, "Function annotations are not supported by SVM2 yet")
        args = node.args
        if (args.posonlyargs or args.vararg or args.kwonlyargs or args.kwarg
                or args.defaults or any(value is not None for value in args.kw_defaults)):
            self.fail(node, "SVM2 functions currently support required positional/keyword parameters only")
        parameters = tuple(arg.arg for arg in args.args)
        if len(set(parameters)) != len(parameters):
            self.fail(node, "Duplicate function parameter")
        if self.function:
            parent_scope = _ScopeCollector()
            for name in self.parameters:
                parent_scope.bound.add(name)
            for statement in self._current_scope_statements:
                parent_scope.visit(statement)
            child_free_names = _scope_free_names(node.body, parameters)
            captured = child_free_names & parent_scope.bound
            if captured:
                name = sorted(captured)[0]
                self.fail(node, f"Closures are not supported (captured name: {name})")
        child = _Compiler(function=True, parameters=parameters)
        child._current_scope_statements = node.body
        program = child.compile(node.body)
        self.emit("MAKE_FUNCTION", program)
        self.emit("STORE", node.name)

    def class_definition(self, node: ast.ClassDef) -> None:
        if node.decorator_list:
            self.fail(node, "Class decorators are not supported by SVM2 yet")
        if node.keywords:
            self.fail(node, "Class keyword arguments and metaclasses are not supported by SVM2 yet")
        if self.function:
            self.fail(node, "Classes defined inside functions are not supported by SVM2 yet")
        for child in ast.walk(node):
            if isinstance(child, ast.Name) and child.id == "__class__":
                self.fail(child, "__class__ closure references are not supported by SVM2")
            if (
                isinstance(child, ast.Call)
                and isinstance(child.func, ast.Name)
                and child.func.id == "super"
                and not child.args
                and not child.keywords
            ):
                self.fail(child, "Zero-argument super() is not supported by SVM2")

        for base in node.bases:
            self.expression(base)
        class_compiler = _Compiler(class_scope=True)
        class_compiler._current_scope_statements = node.body
        class_program = class_compiler.compile(node.body)
        self.emit("MAKE_CLASS", [node.name, len(node.bases), class_program])
        self.emit("STORE", node.name)

    def compile_module(self, node: ast.Module) -> dict[str, Any]:
        self._current_scope_statements = node.body
        return self.compile(node.body)


def compile_source(source: str) -> dict[str, Any]:
    """Compile source into a JSON-compatible SVM2 program."""
    if len(source.encode("utf-8")) > MAX_SOURCE_SIZE:
        raise VM2CompileError("Source exceeds the SVM2 input size limit")
    try:
        compile(source, "<satanobf>", "exec", dont_inherit=True)
        tree = ast.parse(source)
    except SyntaxError as exc:
        raise VM2CompileError(f"Unable to parse source: {exc}") from exc
    compiler = _Compiler()
    return compiler.compile_module(tree)


def create_vm2_payload(source: str) -> bytes:
    """Compile source and return a compressed, versioned SVM2 payload."""
    program = compile_source(source)
    encoded = json.dumps(program, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if len(encoded) > MAX_SOURCE_SIZE * 4:
        raise VM2CompileError("Compiled SVM2 program exceeds the size limit")
    payload = MAGIC + zlib.compress(encoded, level=9)
    if len(payload) > MAX_COMPRESSED_SIZE:
        raise VM2CompileError("Compressed SVM2 payload exceeds the size limit")
    return payload


def render_vm2_loader(
    payload: bytes,
    runtime_relative_path: str,
    runtime_sha256: str,
    *,
    runtime_public_key: Optional[bytes] = None,
    runtime_signature: Optional[bytes] = None,
    encryption_password: Optional[bytes] = None,
    encryption_password_env: Optional[str] = None,
) -> str:
    """Render a Base512 loader with an AES-GCM protected SVM2 payload."""
    relative = runtime_relative_path.replace("\\", "/")
    parts = tuple(part for part in relative.split("/") if part)
    if not parts or relative.startswith("/") or any(part in {".", ""} for part in relative.split("/")):
        raise ValueError("Runtime path must be a non-empty relative path")
    if len(runtime_sha256) != 64 or any(c not in "0123456789abcdef" for c in runtime_sha256):
        raise ValueError("Runtime digest must be a 64-character lowercase hex digest")
    if not payload.startswith(MAGIC):
        raise ValueError("Invalid SVM2 payload header")
    if encryption_password is not None:
        if not encryption_password or not encryption_password_env or not encryption_password_env.isidentifier():
            raise ValueError("Password-derived SVM2 loaders require a non-empty password and a valid environment variable name")
    elif encryption_password_env is not None:
        raise ValueError("An encryption password environment variable was supplied without a password")
    if (runtime_public_key is None) != (runtime_signature is None):
        raise ValueError("Runtime signature requires both a public key and a signature")
    if runtime_public_key is not None and (
        len(runtime_public_key) != 32 or len(runtime_signature) != 64
    ):
        raise ValueError("Invalid Ed25519 runtime signature material")
    signature_lines = []
    if runtime_public_key is not None and runtime_signature is not None:
        signature_lines = [
            "_sigmod = __import__('cryptography.hazmat.primitives.asymmetric.ed25519', fromlist=('Ed25519PublicKey',))",
            f"_sigkey = getattr(_sigmod, 'Ed25519PublicKey').from_public_bytes(bytes({tuple(runtime_public_key)!r}))",
            f"_sigkey.verify(bytes({tuple(runtime_signature)!r}), bytes.fromhex({runtime_sha256!r}))",
        ]
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise RuntimeError(
            "SVM2 payload encryption requires cryptography. "
            "Install it with: python -m pip install 'satanobf[protect]'"
        ) from exc

    key_text = None
    mask = None
    if encryption_password is not None:
        try:
            from argon2.low_level import Type, hash_secret_raw
        except ImportError as exc:
            raise RuntimeError(
                "Password-derived SVM2 encryption requires argon2-cffi. "
                "Install it with: python -m pip install 'satanobf[protect]'"
            ) from exc
        salt = secrets.token_bytes(16)
        aad = PASSWORD_MAGIC + salt
        key = hash_secret_raw(
            secret=encryption_password,
            salt=salt,
            time_cost=3,
            memory_cost=65536,
            parallelism=1,
            hash_len=32,
            type=Type.ID,
        )
        nonce = secrets.token_bytes(12)
        encrypted_blob = PASSWORD_MAGIC + salt + nonce + AESGCM(key).encrypt(
            nonce, payload[len(MAGIC):], aad
        )
        decryption_lines = [
            f"if _b[:8] != {PASSWORD_MAGIC!r}: raise ValueError('Invalid password-protected SVM2 payload')",
            f"_secret = __import__('os').environ.get({encryption_password_env!r})",
            "if not _secret: raise RuntimeError('Required decryption secret is missing')",
            "_argon = __import__('argon2.low_level', fromlist=('hash_secret_raw', 'Type'))",
            "_key = getattr(_argon, 'hash_secret_raw')(_secret.encode('utf-8'), _b[8:24], time_cost=3, memory_cost=65536, parallelism=1, hash_len=32, type=getattr(_argon, 'Type').ID)",
            "_g = __import__('cryptography.hazmat.primitives.ciphers.aead', fromlist=('AESGCM',))",
            "_a0 = getattr(_g, 'AESGCM')(_key)",
            f"_b = {MAGIC!r} + _a0.decrypt(_b[24:36], _b[36:], _b[:24])",
        ]
    else:
        key = secrets.token_bytes(32)
        nonce = secrets.token_bytes(12)
        encrypted_blob = MAGIC + nonce + AESGCM(key).encrypt(nonce, payload[len(MAGIC):], MAGIC)
        mask = secrets.randbelow(255) + 1
        hidden_key = bytes(value ^ mask for value in key)
        key_text = _base512_encode(hidden_key)
        decryption_lines = [
            f"_k = _d({key_text!r}, 32)",
            f"_k = bytes((_x ^ {mask} for _x in _k))",
            "_g = __import__('cryptography.hazmat.primitives.ciphers.aead', fromlist=('AESGCM',))",
            "_a0 = getattr(_g, 'AESGCM')(_k)",
            "_b = _b[:8] + _a0.decrypt(_b[8:20], _b[20:], _b[:8])",
        ]
    payload_text = _base512_encode(encrypted_blob)
    lines = [
        "import hashlib as _h",
        "import importlib.util as _u",
        "import pathlib as _p",
        "import sys as _s",
        "def _d(_v, _n):",
        "    _o = bytearray()",
        "    _a = 0",
        "    _b = 0",
        "    for _c in _v:",
        "        _q = ord(_c) - 57344",
        "        if _q < 0 or _q > 511: raise ValueError('Invalid SVM2 payload symbol')",
        "        _a = (_a << 9) | _q",
        "        _b += 9",
        "        while _b >= 8:",
        "            _b -= 8",
        "            _o.append((_a >> _b) & 255)",
        "            _a &= (1 << _b) - 1",
        "    if _b and _a: raise ValueError('Invalid SVM2 payload padding')",
        "    if len(_o) == _n + 1 and _o[-1] == 0: del _o[-1]",
        "    if len(_o) != _n: raise ValueError('Invalid SVM2 payload length')",
        "    return bytes(_o)",
        f"_b = _d({payload_text!r}, {len(encrypted_blob)})",
        f"_r = _p.Path(__file__).resolve().parent.joinpath(*{relative!r}.split('/'))",
        "if not _r.is_file() or _r.is_symlink() or _r.stat().st_size > 67108864:",
        "    raise ImportError('SVM2 native runtime is missing or invalid')",
        f"if _h.sha256(_r.read_bytes()).hexdigest() != {runtime_sha256!r}:",
        "    raise ImportError('SVM2 native runtime verification failed')",
        *signature_lines,
        "_m = _s.modules.get('_satanobf_vm2')",
        f"if _m is None or getattr(_m, '__satanobf_runtime_sha256__', None) != {runtime_sha256!r}:",
        "    _s0 = _u.spec_from_file_location('_satanobf_vm2', str(_r))",
        "    if _s0 is None or _s0.loader is None: raise ImportError('Cannot load SVM2 runtime')",
        "    _m = _u.module_from_spec(_s0)",
        "    _s.modules['_satanobf_vm2'] = _m",
        "    try:",
        "        _s0.loader.exec_module(_m)",
        "    except BaseException:",
        "        _s.modules.pop('_satanobf_vm2', None)",
        "        raise",
        f"    _m.__satanobf_runtime_sha256__ = {runtime_sha256!r}",
        *decryption_lines,
        "_m.run(_b, globals())",
    ]
    return "\n".join(lines) + "\n"
