"""Conservative Python-to-Rust transpiler for SATANOBF."""
from __future__ import annotations

import ast
import math
from typing import Dict, Iterable, Optional

class RustTranspileError(ValueError):
    """Raised when source is outside the supported statically typed subset."""

_TYPES = {"int": "i64", "float": "f64", "bool": "bool", "str": "String"}
_RESERVED = {
    "as", "break", "const", "continue", "crate", "else", "enum", "extern", "false",
    "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut",
    "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait",
    "true", "type", "unsafe", "use", "where", "while", "async", "await", "dyn",
    "abstract", "become", "box", "do", "final", "macro", "override", "priv",
    "typeof", "unsized", "virtual", "yield", "try", "union", "gen",
}
_BUILTINS = {"print", "len", "abs", "str", "int", "float", "range"}
_DISPLAY = {"i64", "f64", "bool", "String"}

def _name(value: str) -> str:
    return "_py_" + value if value in _RESERVED or value in {"main", "_"} else value

def _string(value: str) -> str:
    out = []
    for ch in value:
        n = ord(ch)
        if ch == "\\": out.append("\\\\")
        elif ch == '"': out.append('\\"')
        elif ch == "\n": out.append("\\n")
        elif ch == "\r": out.append("\\r")
        elif ch == "\t": out.append("\\t")
        elif ch == "\0": out.append("\\0")
        elif n < 32 or n == 127: out.append(f"\\u{{{n:x}}}")
        else: out.append(ch)
    return '"' + "".join(out) + '"'

class _Translator:
    def __init__(self, source: str, filename: str):
        self.filename = filename
        try:
            self.tree = ast.parse(source, filename=filename)
        except SyntaxError as exc:
            raise RustTranspileError(str(exc)) from exc
        self.functions = {}
        self.constants = {}
        self.constant_types = {}
        self.counter = 0
        self.used = {n.id for n in ast.walk(self.tree) if isinstance(n, ast.Name)}
        self._find_functions()
        self._find_constants()

    def fail(self, node: ast.AST, message: str):
        line = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0) + 1
        raise RustTranspileError(f"{self.filename}:{line}:{col}: {message}")

    def annotation(self, node: Optional[ast.expr], owner: ast.AST) -> Optional[str]:
        if node is None:
            return None
        if isinstance(node, ast.Constant) and node.value is None:
            return "()"
        if isinstance(node, ast.Name) and node.id in _TYPES:
            return _TYPES[node.id]
        self.fail(owner, "annotations must use int, float, bool, str, or None")

    def _find_functions(self):
        for node in self.tree.body:
            if not isinstance(node, ast.FunctionDef):
                continue
            if node.name in self.functions:
                self.fail(node, f"duplicate function '{node.name}'")
            if node.name in _BUILTINS:
                self.fail(node, f"function name '{node.name}' conflicts with a supported built-in")
            if node.decorator_list or getattr(node, "type_params", None):
                self.fail(node, "decorators and generic functions are not supported")
            args = node.args
            if args.posonlyargs or args.vararg or args.kwarg or args.kwonlyargs or args.defaults or args.kw_defaults:
                self.fail(node, "positional-only, keyword-only, default, and variadic parameters are not supported")
            params = {}
            for arg in args.args:
                typ = self.annotation(arg.annotation, arg)
                if typ is None:
                    self.fail(arg, f"parameter '{arg.arg}' needs a type annotation")
                params[arg.arg] = typ
            result = self.annotation(node.returns, node) or "()"
            if node.returns is None and any(
                isinstance(n, ast.Return) and n.value is not None
                for n in ast.walk(node) if n is not node
            ):
                self.fail(node, "functions returning a value need an explicit return annotation")
            self.functions[node.name] = (node, params, result)

    def _find_constants(self):
        counts, expressions = {}, {}
        for node in self.tree.body:
            if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if not isinstance(target, ast.Name):
                    self.fail(target, "only simple global assignments are supported")
                if target.id in self.functions:
                    self.fail(target, "a global variable cannot have the same name as a function")
                if target.id in _BUILTINS:
                    self.fail(target, f"global name '{target.id}' conflicts with a supported built-in")
                value = node.value
                if value is not None and self._literal(value):
                    expressions[target.id] = value
                else:
                    expressions.pop(target.id, None)
                counts[target.id] = counts.get(target.id, 0) + 1
        for key, value in expressions.items():
            if counts[key] == 1:
                self.constants[key] = self.expr(value, {})
                self.constant_types[key] = self.infer(value, {})

    @staticmethod
    def _literal(node: ast.expr) -> bool:
        return isinstance(node, ast.Constant) and isinstance(node.value, (str, int, float, bool))

    def infer(self, node: Optional[ast.expr], env: Dict[str, str]) -> Optional[str]:
        if node is None:
            return None
        if isinstance(node, ast.Constant):
            if node.value is None: return "()"
            if isinstance(node.value, bool): return "bool"
            if isinstance(node.value, int): return "i64"
            if isinstance(node.value, float): return "f64"
            if isinstance(node.value, str): return "String"
            return None
        if isinstance(node, ast.Name):
            if node.id in env: return env[node.id]
            return self.constant_types.get(node.id)
        if isinstance(node, ast.JoinedStr): return "String"
        if isinstance(node, ast.UnaryOp):
            return "bool" if isinstance(node.op, ast.Not) else self.infer(node.operand, env)
        if isinstance(node, (ast.BoolOp, ast.Compare)): return "bool"
        if isinstance(node, ast.IfExp):
            left, right = self.infer(node.body, env), self.infer(node.orelse, env)
            return left if left == right else None
        if isinstance(node, ast.BinOp):
            left, right = self.infer(node.left, env), self.infer(node.right, env)
            if isinstance(node.op, ast.Add) and left == right == "String": return "String"
            if left in {"i64", "f64"} and right in {"i64", "f64"}:
                return "f64" if isinstance(node.op, (ast.Div, ast.Pow)) or "f64" in {left, right} else "i64"
            return None
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            name = node.func.id
            if name in self.functions: return self.functions[name][2]
            if name == "len": return "i64"
            if name == "str": return "String"
            if name == "int": return "i64"
            if name == "float": return "f64"
            if name == "abs" and node.args: return self.infer(node.args[0], env)
        return None

    def collect(self, statements: Iterable[ast.stmt], env: Dict[str, str]) -> Dict[str, str]:
        locals_found, pending = {}, []
        def gather(items):
            for item in items:
                pending.append(item)
                if isinstance(item, (ast.If, ast.For, ast.While)):
                    gather(item.body)
                    gather(item.orelse)
        gather(statements)
        for _ in range(max(2, len(pending) + 1)):
            changed = False
            for node in pending:
                candidates = []
                if isinstance(node, ast.Assign):
                    candidates.extend((target, node.value, None) for target in node.targets)
                elif isinstance(node, ast.AnnAssign):
                    candidates.append((node.target, node.value, node.annotation))
                elif isinstance(node, ast.For) and isinstance(node.target, ast.Name):
                    candidates.append((node.target, ast.Constant(0), None))
                for target, value, annotation in candidates:
                    if not isinstance(target, ast.Name):
                        self.fail(target, "only simple variable assignments are supported")
                    if target.id in _BUILTINS:
                        self.fail(target, f"variable '{target.id}' shadows a supported built-in")
                    declared = self.annotation(annotation, node) if annotation is not None else None
                    inferred = self.infer(value, env)
                    if declared and inferred and declared != inferred:
                        self.fail(node, f"annotation for '{target.id}' conflicts with its value type")
                    typ = declared or inferred
                    if target.id in env:
                        if typ is not None and typ != env[target.id]:
                            self.fail(node, f"variable '{target.id}' changes type from {env[target.id]} to {typ}")
                    elif typ is not None:
                        env[target.id] = typ
                        locals_found[target.id] = typ
                        changed = True
            if not changed:
                break
        for node in pending:
            if isinstance(node, (ast.Global, ast.Nonlocal, ast.ClassDef, ast.AsyncFunctionDef, ast.With, ast.AsyncWith, ast.Try)):
                self.fail(node, f"{type(node).__name__} is outside the supported Rust subset")
            if isinstance(node, ast.AugAssign):
                if not isinstance(node.target, ast.Name) or node.target.id not in env:
                    self.fail(node, "augmented assignment needs an already declared variable")
                typ = self.infer(node.value, env)
                if typ != env[node.target.id] or typ not in {"i64", "f64"}:
                    self.fail(node, "augmented assignment needs matching numeric types")
        return locals_found

    def display(self, node: ast.expr, env: Dict[str, str]) -> str:
        typ = self.infer(node, env)
        if typ not in _DISPLAY:
            self.fail(node, "only int, float, bool, and str values can be formatted")
        expr = self.expr(node, env)
        return f'(if {expr} {{ "True" }} else {{ "False" }})' if typ == "bool" else expr

    def expr(self, node: ast.expr, env: Dict[str, str]) -> str:
        if isinstance(node, ast.Constant):
            value = node.value
            if value is None: return "()"
            if isinstance(value, bool): return "true" if value else "false"
            if isinstance(value, int):
                if not -(1 << 63) < value < (1 << 63):
                    self.fail(node, "integer literals must fit in signed 64-bit range")
                return f"{value}i64"
            if isinstance(value, float):
                if not math.isfinite(value): self.fail(node, "non-finite float literals are not supported")
                return f"{repr(value)}f64"
            if isinstance(value, str): return f"String::from({_string(value)})"
            self.fail(node, "bytes, complex, and this literal type are not supported")
        if isinstance(node, ast.Name):
            if node.id in env: return _name(node.id)
            if node.id in self.constants: return self.constants[node.id]
            self.fail(node, f"unknown name '{node.id}'")
        if isinstance(node, ast.UnaryOp):
            value, typ = self.expr(node.operand, env), self.infer(node.operand, env)
            if isinstance(node.op, ast.Not) and typ == "bool": return f"(!({value}))"
            if isinstance(node.op, ast.USub) and typ in {"i64", "f64"}: return f"(-({value}))"
            if isinstance(node.op, ast.UAdd) and typ in {"i64", "f64"}: return f"({value})"
            self.fail(node, "unsupported unary operation or operand type")
        if isinstance(node, ast.BinOp):
            lt, rt = self.infer(node.left, env), self.infer(node.right, env)
            left, right = self.expr(node.left, env), self.expr(node.right, env)
            if isinstance(node.op, ast.Add) and lt == rt == "String":
                return f'format!("{{}}{{}}", {left}, {right})'
            if lt not in {"i64", "f64"} or rt not in {"i64", "f64"}:
                self.fail(node, "arithmetic needs two numbers (or two strings with +)")
            if isinstance(node.op, ast.Pow):
                if lt == rt == "i64": self.fail(node, "integer exponentiation is not supported")
                return f"(({left}) as f64).powf(({right}) as f64)"
            if isinstance(node.op, ast.Div):
                return f"((({left}) as f64) / (({right}) as f64))"
            ops = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*",
                   ast.BitAnd: "&", ast.BitOr: "|", ast.BitXor: "^",
                   ast.LShift: "<<", ast.RShift: ">>"}
            op = next((v for k, v in ops.items() if isinstance(node.op, k)), None)
            if op is None: self.fail(node, "operator is unsupported (// and % are not translated)")
            if isinstance(node.op, (ast.BitAnd, ast.BitOr, ast.BitXor, ast.LShift, ast.RShift)) and (lt != "i64" or rt != "i64"):
                self.fail(node, "bitwise operations need integer operands")
            if lt != rt:
                left, right = f"(({left}) as f64)", f"(({right}) as f64)"
            return f"(({left}) {op} ({right}))"
        if isinstance(node, ast.BoolOp):
            if any(self.infer(v, env) != "bool" for v in node.values):
                self.fail(node, "and/or require boolean operands")
            op = " && " if isinstance(node.op, ast.And) else " || "
            return "(" + op.join(self.expr(v, env) for v in node.values) + ")"
        if isinstance(node, ast.Compare):
            if len(node.ops) != 1 or len(node.comparators) != 1:
                self.fail(node, "chained comparisons are not supported")
            ops = {ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.LtE: "<=",
                   ast.Gt: ">", ast.GtE: ">="}
            op = next((v for k, v in ops.items() if isinstance(node.ops[0], k)), None)
            if op is None: self.fail(node, "comparison operator is not supported")
            if self.infer(node.left, env) != self.infer(node.comparators[0], env):
                self.fail(node, "comparison operands must have the same type")
            return f"({self.expr(node.left, env)} {op} {self.expr(node.comparators[0], env)})"
        if isinstance(node, ast.IfExp):
            if self.infer(node.test, env) != "bool": self.fail(node.test, "condition must be boolean")
            if self.infer(node.body, env) != self.infer(node.orelse, env):
                self.fail(node, "conditional branches must have the same type")
            return f"(if {self.expr(node.test, env)} {{ {self.expr(node.body, env)} }} else {{ {self.expr(node.orelse, env)} }})"
        if isinstance(node, ast.JoinedStr):
            fmt, args = [], []
            for part in node.values:
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    fmt.append(part.value.replace("{", "{{").replace("}", "}}"))
                elif isinstance(part, ast.FormattedValue) and part.conversion == -1 and part.format_spec is None:
                    fmt.append("{}")
                    args.append(self.display(part.value, env))
                else: self.fail(part, "f-string conversions and format specifications are not supported")
            return f'format!({_string("".join(fmt))}{", " if args else ""}{", ".join(args)})'
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            name = node.func.id
            if node.keywords: self.fail(node, "keyword arguments in function calls are not supported")
            if name in env and name in _BUILTINS:
                self.fail(node, f"calling shadowed built-in '{name}' is not supported")
            args = [self.expr(a, env) for a in node.args]
            if name in self.functions:
                _, params, _ = self.functions[name]
                if len(args) != len(params): self.fail(node, f"'{name}' expects {len(params)} positional arguments")
                values = []
                for arg, code, expected in zip(node.args, args, params.values()):
                    typ = self.infer(arg, env)
                    if typ != expected: self.fail(arg, f"'{name}' expects {expected}, got {typ or 'unknown'}")
                    if expected == "String" and isinstance(arg, ast.Name) and arg.id in env:
                        code += ".clone()"
                    values.append(code)
                return f"{_name(name)}({', '.join(values)})"
            if name == "len" and len(node.args) == 1 and self.infer(node.args[0], env) == "String":
                return f"({args[0]}.chars().count() as i64)"
            if name == "abs" and len(args) == 1 and self.infer(node.args[0], env) in {"i64", "f64"}:
                return f"({args[0]}).abs()"
            if name == "str" and len(node.args) == 1:
                return f'format!("{{}}", {self.display(node.args[0], env)})'
            if name == "int" and len(args) == 1 and self.infer(node.args[0], env) in {"i64", "f64"}:
                return f"(({args[0]}) as i64)"
            if name == "float" and len(args) == 1 and self.infer(node.args[0], env) in {"i64", "f64"}:
                return f"(({args[0]}) as f64)"
            self.fail(node, f"call to '{name}' is not supported")
        self.fail(node, f"expression {type(node).__name__} is not supported")

    def print_stmt(self, node: ast.Call, env: Dict[str, str]) -> str:
        sep, end = " ", "\n"
        for kw in node.keywords:
            if kw.arg not in {"sep", "end"} or not isinstance(kw.value, ast.Constant) or not isinstance(kw.value.value, str):
                self.fail(kw, "print supports only literal sep= and end= values")
            if kw.arg == "sep": sep = kw.value.value
            else: end = kw.value.value
        args = [self.display(arg, env) for arg in node.args]
        if not args:
            return "println!();" if end == "\n" else f"print!({_string(end)});"
        fmt = sep.replace("{", "{{").replace("}", "}}").join(["{}"] * len(args))
        fmt += ("" if end == "\n" else end.replace("{", "{{").replace("}", "}}"))
        macro = "println" if end == "\n" else "print"
        return f"{macro}!({_string(fmt)}, {', '.join(args)});"

    def block(self, statements, env, in_function: bool):
        out = []
        for node in statements:
            out.extend(self.statement(node, env, in_function))
        return out

    def statement(self, node, env, in_function: bool):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if len(targets) != 1 or not isinstance(targets[0], ast.Name):
                self.fail(node, "only one simple assignment target is supported")
            if node.value is None: return []
            name = targets[0].id
            typ = self.infer(node.value, env)
            if name not in env: self.fail(node, f"'{name}' has no inferred type")
            if typ != env[name]: self.fail(node, f"assignment to '{name}' changes its type")
            rhs = self.expr(node.value, env)
            if env[name] == "String" and isinstance(node.value, ast.Name) and node.value.id in env and node.value.id != name:
                rhs += ".clone()"
            return [f"{_name(name)} = {rhs};"]
        if isinstance(node, ast.AugAssign):
            if not isinstance(node.target, ast.Name) or node.target.id not in env:
                self.fail(node, "augmented assignment needs an existing variable")
            if env[node.target.id] not in {"i64", "f64"} or self.infer(node.value, env) != env[node.target.id]:
                self.fail(node, "augmented assignment needs matching numeric types")
            ops = {ast.Add: "+=", ast.Sub: "-=", ast.Mult: "*="}
            op = next((v for k, v in ops.items() if isinstance(node.op, k)), None)
            if op is None: self.fail(node, "augmented operator is not supported")
            return [f"{_name(node.target.id)} {op} {self.expr(node.value, env)};"]
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            if isinstance(node.value.func, ast.Name) and node.value.func.id == "print":
                return [self.print_stmt(node.value, env)]
            return [self.expr(node.value, env) + ";"]
        if isinstance(node, ast.If):
            if self.infer(node.test, env) != "bool": self.fail(node.test, "if conditions must be explicit booleans")
            body = self.block(node.body, env, in_function)
            other = self.block(node.orelse, env, in_function)
            lines = [f"if {self.expr(node.test, env)} {{"] + self.indent(body) + ["}"]
            if other:
                lines[-1] += " else {"
                lines += self.indent(other) + ["}"]
            return lines
        if isinstance(node, ast.While):
            if node.orelse: self.fail(node, "while-else is not supported")
            if self.infer(node.test, env) != "bool": self.fail(node.test, "while conditions must be booleans")
            return [f"while {self.expr(node.test, env)} {{"] + self.indent(self.block(node.body, env, in_function)) + ["}"]
        if isinstance(node, ast.For):
            if node.orelse: self.fail(node, "for-else is not supported")
            if not isinstance(node.target, ast.Name) or not isinstance(node.iter, ast.Call) or not isinstance(node.iter.func, ast.Name) or node.iter.func.id != "range":
                self.fail(node, "for loops must use 'for name in range(...)'")
            call = node.iter
            if call.keywords or not 1 <= len(call.args) <= 3:
                self.fail(call, "range accepts one to three positional arguments")
            if len(call.args) == 3 and not (isinstance(call.args[2], ast.Constant) and call.args[2].value == 1):
                self.fail(call, "range step must be the literal 1")
            bounds = call.args[:2]
            if any(self.infer(x, env) != "i64" for x in bounds): self.fail(call, "range bounds must be integers")
            codes = [self.expr(x, env) for x in bounds]
            start, end = ("0i64", codes[0]) if len(codes) == 1 else (codes[0], codes[1])
            name = f"__satanobf_range_{self.counter}"
            self.counter += 1
            while name in self.used: name += "_"
            self.used.add(name)
            loop_body = [f"{_name(node.target.id)} = {name};"] + self.block(node.body, env, in_function)
            return [f"for {name} in {start}..{end} {{"] + self.indent(loop_body) + ["}"]
        if isinstance(node, ast.Return):
            if not in_function: self.fail(node, "return is only valid inside functions")
            expected = self.current_return
            actual = "()" if node.value is None else self.infer(node.value, env)
            if actual != expected: self.fail(node, f"return type mismatch: expected {expected}, got {actual or 'unknown'}")
            return ["return;" if node.value is None else f"return {self.expr(node.value, env)};"]
        if isinstance(node, ast.Break): return ["break;"]
        if isinstance(node, ast.Continue): return ["continue;"]
        if isinstance(node, ast.Pass): return []
        self.fail(node, f"{type(node).__name__} is not supported in the Rust subset")

    @staticmethod
    def indent(lines):
        return ["    " + line for line in lines]

    def _function(self, name, record):
        node, params, result = record
        env = dict(params)
        body = list(node.body)
        if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
            body = body[1:]
        locals_found = self.collect(body, env)
        self.current_return = result
        mutated = set()
        for item in ast.walk(node):
            if isinstance(item, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                targets = item.targets if isinstance(item, ast.Assign) else [item.target]
                mutated.update(t.id for t in targets if isinstance(t, ast.Name))
            elif isinstance(item, ast.For) and isinstance(item.target, ast.Name):
                mutated.add(item.target.id)
        signature = ", ".join(
            f"{'mut ' if arg in mutated else ''}{_name(arg)}: {typ}"
            for arg, typ in params.items()
        )
        output_type = "" if result == "()" else f" -> {result}"
        lines = [f"fn {_name(name)}({signature}){output_type} {{"]
        lines.extend(f"    let mut {_name(n)}: {t};" for n, t in locals_found.items())
        lines.extend(self.indent(self.block(body, env, True)))
        lines.append("}")
        return "\n".join(lines)

    def validate_loop_control(self, nodes, depth=0):
        for node in nodes:
            if isinstance(node, (ast.Break, ast.Continue)) and depth == 0:
                self.fail(node, "break/continue must be inside a loop")
            if isinstance(node, (ast.For, ast.While)):
                self.validate_loop_control(node.body, depth + 1)
                self.validate_loop_control(node.orelse, depth)
            elif isinstance(node, ast.If):
                self.validate_loop_control(node.body, depth)
                self.validate_loop_control(node.orelse, depth)

    def translate(self):
        self.validate_loop_control(self.tree.body)
        functions = [self._function(name, record) for name, record in self.functions.items()]
        main_body = []
        body = list(self.tree.body)
        if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
            body = body[1:]
        for node in body:
            if isinstance(node, ast.FunctionDef): continue
            if isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
                test = node.test
                guard = (
                    len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq)
                    and len(test.comparators) == 1 and isinstance(test.left, ast.Name)
                    and test.left.id == "__name__" and isinstance(test.comparators[0], ast.Constant)
                    and test.comparators[0].value == "__main__"
                )
                if guard:
                    if node.orelse: self.fail(node, "__main__ guard cannot contain an else branch")
                    main_body.extend(node.body)
                    continue
            main_body.append(node)
        env = {}
        locals_found = self.collect(main_body, env)
        lines = ["fn main() {"]
        lines.extend(f"    let mut {_name(n)}: {t};" for n, t in locals_found.items())
        lines.extend(self.indent(self.block(main_body, env, False)))
        lines.append("}")
        result = ["// Generated by SATANOBF. Review and test before distribution."]
        result.extend(functions)
        result.append("\n".join(lines))
        return "\n\n".join(result) + "\n"

def transpile_python_to_rust(source: str, filename: str = "<input>") -> str:
    """Translate the supported Python subset to dependency-free Rust source."""
    return _Translator(source, filename).translate()
