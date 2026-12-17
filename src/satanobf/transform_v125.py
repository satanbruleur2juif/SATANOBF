"""Extended AST pipeline with runtime-backed literal decoding and builtin aliases."""
from __future__ import annotations

import ast
import hashlib
import secrets
from typing import Dict, List, Optional, Set

from .symbols import rename_private_symbols
from .licensing import render_license_guard

from .transform import (
    TransformOutput,
    _SafetyInspector,
    _ScopePlanner,
    _LocalRenamer,
    _docstring_nodes,
    _pattern_constant_nodes,
    _fstring_constant_nodes,
    _annotation_constant_nodes,
    _has_future_annotations,
    _unique_identifier,
)

_BUILTINS = (
    "print", "len", "range", "enumerate", "zip", "str", "int", "float",
    "bool", "list", "tuple", "dict", "set", "bytes", "bytearray", "sum",
    "min", "max", "abs", "round", "sorted", "reversed", "all", "any",
    "map", "filter", "ord", "chr", "hex", "oct", "bin", "repr", "format",
    "isinstance", "issubclass", "type", "super", "property", "staticmethod",
    "classmethod", "Exception", "ValueError", "TypeError", "RuntimeError",
)


class _Bindings(ast.NodeVisitor):
    def __init__(self) -> None:
        self.bound: Set[str] = set()
        self.loaded: Set[str] = set()

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.bound.add(node.id)
        elif isinstance(node.ctx, ast.Load):
            self.loaded.add(node.id)

    def visit_arg(self, node: ast.arg) -> None:
        self.bound.add(node.arg)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.bound.add(node.name)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.bound.add(node.name)
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.bound.add(node.name)
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        self.bound.update(alias.asname or alias.name.split(".", 1)[0] for alias in node.names)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        self.bound.update(alias.asname or alias.name for alias in node.names if alias.name != "*")

    def visit_Global(self, node: ast.Global) -> None:
        self.bound.update(node.names)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        self.bound.update(node.names)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self.bound.add(node.name)
        self.generic_visit(node)

    def visit_MatchAs(self, node: ast.MatchAs) -> None:
        if node.name:
            self.bound.add(node.name)
        self.generic_visit(node)

    def visit_MatchStar(self, node: ast.MatchStar) -> None:
        if node.name:
            self.bound.add(node.name)
        self.generic_visit(node)

    def visit_MatchMapping(self, node: ast.MatchMapping) -> None:
        if node.rest:
            self.bound.add(node.rest)
        self.generic_visit(node)


class _BuiltinAliases(ast.NodeTransformer):
    def __init__(self, aliases: Dict[str, str]) -> None:
        self.aliases = aliases

    def visit_Name(self, node: ast.Name) -> ast.AST:
        if isinstance(node.ctx, ast.Load) and node.id in self.aliases:
            node.id = self.aliases[node.id]
        return node


class _ConditionalInverter(ast.NodeTransformer):
    def visit_If(self, node: ast.If) -> ast.AST:
        self.generic_visit(node)
        original_body = node.body
        original_else = node.orelse
        node.test = ast.UnaryOp(op=ast.Not(), operand=node.test)
        node.body = original_else or [ast.copy_location(ast.Pass(), node)]
        node.orelse = original_body
        return node

    def visit_IfExp(self, node: ast.IfExp) -> ast.AST:
        self.generic_visit(node)
        node.test = ast.UnaryOp(op=ast.Not(), operand=node.test)
        node.body, node.orelse = node.orelse, node.body
        return node


def _plan_builtin_aliases(tree: ast.Module) -> Dict[str, str]:
    scan = _Bindings()
    scan.visit(tree)
    occupied = set(scan.bound)
    occupied.update(node.id for node in ast.walk(tree) if isinstance(node, ast.Name))
    occupied.update(node.arg for node in ast.walk(tree) if isinstance(node, ast.arg))
    occupied.update(
        node.name for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    aliases: Dict[str, str] = {}
    index = 1
    for name in _BUILTINS:
        if name not in scan.loaded or name in scan.bound:
            continue
        while f"v{index}" in occupied:
            index += 1
        aliases[name] = f"v{index}"
        occupied.add(f"v{index}")
        index += 1
    return aliases


def _alias_preamble(aliases: Dict[str, str]) -> List[ast.stmt]:
    result: List[ast.stmt] = []
    for builtin, alias in aliases.items():
        numbers = ", ".join(str(value) for value in builtin.encode("ascii"))
        source = (
            f"{alias} = (__builtins__ if type(__builtins__) is dict "
            f"else __builtins__.__dict__)[bytes(({numbers},)).decode('ascii')]"
        )
        result.extend(ast.parse(source).body)
    return result


def _blake2s_keystream(seed: bytes, length: int, nonce: bytes = b"") -> bytes:
    """Derive a BLAKE2s stream; nonce mode is domain-separated and length-bound."""
    output = bytearray()
    counter = 0
    prefix = (
        b"SATANOBF-XOR-V2\x00" + nonce + length.to_bytes(8, "big")
        if nonce else b""
    )
    while len(output) < length:
        counter_bytes = counter.to_bytes(8, "big")
        material = prefix + counter_bytes if nonce else counter_bytes
        block = hashlib.blake2s(material, key=seed, digest_size=32).digest()
        output.extend(block)
        counter += 1
    return bytes(output[:length])


def _inline_xor_helper_source(
    helper: str, hash_alias: str, cache_alias: str, kind: str, bytes_alias: str
) -> str:
    """Build a compact self-contained literal decoder backed by the standard library."""
    conversion = {
        "text": "return decoded.decode('utf-8', 'surrogatepass')",
        "number": "return _int.from_bytes(decoded, 'big')",
        "bytes": "return decoded",
        "float": "return _float.fromhex(decoded.decode('ascii'))",
    }
    if kind not in conversion:
        raise ValueError(f"Unsupported literal kind: {kind}")
    return (
        f"@{cache_alias}.lru_cache(maxsize=None)\n"
        f"def {helper}(data, seed, nonce, _bytes={bytes_alias}.bytes, _int={bytes_alias}.int, _float={bytes_alias}.float, _hash={hash_alias}.blake2s):\n"
        "    key = _bytes(seed)\n"
        "    iv = _bytes(nonce)\n"
        "    size = len(data)\n"
        "    prefix = b'SATANOBF-XOR-V2\\x00' + iv + size.to_bytes(8, 'big')\n"
        "    stream = bytearray()\n"
        "    for counter in range((size + 31) // 32):\n"
        "        material = prefix + counter.to_bytes(8, 'big')\n"
        "        stream.extend(_hash(material, key=key, digest_size=32).digest())\n"
        "    decoded = _bytes(value ^ stream[index] for index, value in enumerate(data))\n"
        f"    {conversion[kind]}\n"
    )


def _legacy_literal_helper_source(
    helper: str, cache_alias: str, kind: str, bytes_alias: str
) -> str:
    """Build a cached one-file decoder for the original portable XOR format."""
    return {
        "text": (
            f"@{cache_alias}.lru_cache(maxsize=None)\n"
            f"def {helper}(data, keys, _bytes={bytes_alias}.bytes):\n"
            "    for key in reversed(keys):\n"
            "        data = _bytes((item ^ key for item in data))\n"
            "    return data.decode('utf-8', 'surrogatepass')\n"
        ),
        "number": (
            f"@{cache_alias}.lru_cache(maxsize=None)\n"
            f"def {helper}(data, keys, _bytes={bytes_alias}.bytes, _int={bytes_alias}.int):\n"
            "    for key in reversed(keys):\n"
            "        data = _bytes((item ^ key for item in data))\n"
            "    return _int.from_bytes(data, 'big')\n"
        ),
        "bytes": (
            f"@{cache_alias}.lru_cache(maxsize=None)\n"
            f"def {helper}(data, keys, _bytes={bytes_alias}.bytes):\n"
            "    for key in reversed(keys):\n"
            "        data = _bytes((item ^ key for item in data))\n"
            "    return data\n"
        ),
        "float": (
            f"@{cache_alias}.lru_cache(maxsize=None)\n"
            f"def {helper}(data, keys, _bytes={bytes_alias}.bytes, _float={bytes_alias}.float):\n"
            "    for key in reversed(keys):\n"
            "        data = _bytes((item ^ key for item in data))\n"
            "    return _float.fromhex(data.decode('ascii'))\n"
        ),
    }[kind]


#: Below this many raw payload bytes, a self-contained strong_xor literal skips
#: its own 32-byte seed + 16-byte nonce (48 bytes of key material, ~96 hex
#: characters once compacted) and falls back to the lightweight per-round XOR
#: used by the legacy (non strong_xor) mode instead. That fixed 48-byte cost is
#: paid by every literal regardless of its own size, so for small constants
#: (flags, short ints, short strings) it dominates the generated source far
#: more than the payload itself. This is purely a size trade-off: the
#: lightweight keys are just as visible in the generated source as the heavy
#: seed/nonce would be, so it does not change what an attacker who has the
#: output file can recover.
_SMALL_LITERAL_THRESHOLD = 24


class _LiteralEncoder(ast.NodeTransformer):
    def __init__(self, helper: str, method: str, protected: Set[int], rounds: int,
                 runtime_alias: Optional[str], kind: str, strong_xor: bool = False,
                 bytes_alias: str = "_sbb", helper_small: Optional[str] = None,
                 small_threshold: int = _SMALL_LITERAL_THRESHOLD) -> None:
        self.helper = helper
        self.method = method
        self.protected = protected
        self.rounds = rounds
        self.runtime_alias = runtime_alias
        self.kind = kind
        self.strong_xor = strong_xor
        self.bytes_alias = bytes_alias
        self.helper_small = helper_small
        self.small_threshold = small_threshold
        self.used = False
        self.strong_used = False
        self.small_used = False

    def _bytes_from_hex(self, value: bytes) -> ast.Call:
        bytes_object = ast.Attribute(
            value=ast.Attribute(
                value=ast.Name(id=self.bytes_alias, ctx=ast.Load()),
                attr="bytes",
                ctx=ast.Load(),
            ),
            attr="fromhex",
            ctx=ast.Load(),
        )
        return ast.Call(
            func=bytes_object,
            args=[ast.Constant(value=value.hex())],
            keywords=[],
        )

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        expected_types = {"text": str, "number": int, "bytes": bytes, "float": float}
        if id(node) in self.protected or type(node.value) is not expected_types[self.kind]:
            return node
        if self.kind == "text":
            raw = node.value.encode("utf-8", "surrogatepass")
        elif self.kind == "bytes":
            raw = node.value
        elif self.kind == "float":
            raw = node.value.hex().encode("ascii")
        else:
            width = max(1, (node.value.bit_length() + 7) // 8)
            raw = node.value.to_bytes(width, "big", signed=False)

        use_small_literal_path = (
            self.strong_xor
            and self.runtime_alias is None
            and self.helper_small is not None
            and len(raw) < self.small_threshold
        )

        heavy = False
        small = False
        if self.strong_xor and not use_small_literal_path:
            heavy = True
            seed = secrets.token_bytes(32)
            for round_index in range(self.rounds):
                seed = hashlib.blake2s(
                    b"SATANOBF-SEED-V2" + bytes((round_index,)),
                    key=seed, digest_size=32,
                ).digest()
            nonce = secrets.token_bytes(16)
            stream = _blake2s_keystream(seed, len(raw), nonce)
            encoded = bytes(value ^ mask for value, mask in zip(raw, stream))
            parameters = (seed, nonce)
            if self.runtime_alias:
                function = ast.Attribute(
                    value=ast.Name(id=self.runtime_alias, ctx=ast.Load()),
                    attr=self.method, ctx=ast.Load(),
                )
            else:
                function = ast.Name(id=self.helper, ctx=ast.Load())
                self.strong_used = True
        elif use_small_literal_path:
            keys = [secrets.randbelow(254) + 1 for _ in range(self.rounds)]
            encoded = raw
            for key in keys:
                encoded = bytes(value ^ key for value in encoded)
            # The keys are carried as a bytes literal via fromhex(), not as an
            # int tuple. A later encoder pass (e.g. encode_numbers running after
            # encode_strings) would otherwise re-encode each injected int key as
            # its own decoder call, inflating the output far past the heavy path
            # it was meant to undercut. A fromhex() string is immune the same way
            # the heavy path's seed/nonce are.
            parameters = bytes(keys)
            function = ast.Name(id=self.helper_small, ctx=ast.Load())
            self.small_used = True
            small = True
        elif self.runtime_alias:
            seed = secrets.token_bytes(32)
            for round_index in range(self.rounds):
                seed = hashlib.blake2s(
                    seed + bytes((round_index,)), key=seed, digest_size=32
                ).digest()
            stream = _blake2s_keystream(seed, len(raw))
            encoded = bytes(value ^ mask for value, mask in zip(raw, stream))
            parameters = seed
            function = ast.Attribute(
                value=ast.Name(id=self.runtime_alias, ctx=ast.Load()),
                attr=self.method, ctx=ast.Load(),
            )
        else:
            keys = [secrets.randbelow(254) + 1 for _ in range(self.rounds)]
            encoded = raw
            for key in keys:
                encoded = bytes(value ^ key for value in encoded)
            parameters = keys
            function = ast.Name(id=self.helper, ctx=ast.Load())

        data_argument = self._bytes_from_hex(encoded)
        if heavy:
            arguments = [
                data_argument,
                self._bytes_from_hex(parameters[0]),
                self._bytes_from_hex(parameters[1]),
            ]
        elif small:
            arguments = [data_argument, self._bytes_from_hex(parameters)]
        else:
            arguments = [
                data_argument,
                ast.Tuple(elts=[ast.Constant(value=value) for value in parameters], ctx=ast.Load()),
            ]
        call = ast.Call(func=function, args=arguments, keywords=[])
        self.used = True
        return ast.copy_location(call, node)


def _insert_preamble(tree: ast.Module, helper_sources: List[str], runtime_alias: Optional[str],
                     builtin_aliases: Dict[str, str]) -> None:
    nodes: List[ast.stmt] = []
    for source in helper_sources:
        nodes.extend(ast.parse(source).body)
    if runtime_alias:
        nodes.extend(ast.parse(f"import satanobf_runtime as {runtime_alias}").body)
    nodes.extend(_alias_preamble(builtin_aliases))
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


def transform_source(
    source: str,
    *,
    rename_locals: bool = True,
    encode_strings: bool = False,
    encode_numbers: bool = False,
    encode_bytes: bool = False,
    encode_floats: bool = False,
    control_flow: bool = False,
    encoding_rounds: int = 1,
    use_runtime: bool = False,
    strong_xor: bool = False,
    rename_builtins: bool = False,
    rename_private: bool = False,
    license_public_key: Optional[bytes] = None,
    license_file_name: str = "SATANOBF.license",
    license_product: str = "SATANOBF protected script",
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
            warnings.append("Local renaming was skipped for safety because this file uses: "
                            + ", ".join(inspector.reasons)
                            + ". String and integer transformations can still run.")
        else:
            planner = _ScopePlanner(secrets.token_hex(3))
            planner.visit(tree)
            tree = _LocalRenamer(planner.scopes).visit(tree)
            mapping.update(planner.mapping)

    if rename_private:
        tree, private_mapping, private_warnings = rename_private_symbols(tree)
        mapping.update(private_mapping)
        warnings.extend(private_warnings)

    aliases: Dict[str, str] = {}
    if rename_builtins:
        aliases = _plan_builtin_aliases(tree)
        if aliases:
            tree = _BuiltinAliases(aliases).visit(tree)
            mapping["<builtins>"] = dict(aliases)
        else:
            warnings.append("No built-in aliases were applied (no safe, unshadowed built-in references found).")

    if control_flow:
        tree = _ConditionalInverter().visit(tree)

    future_annotations = _has_future_annotations(tree)
    runtime_alias = _unique_identifier(tree, "_sbrt") if use_runtime and (
        encode_numbers or encode_bytes or encode_floats or (encode_strings and not future_annotations)
    ) else None
    inline_cache_alias = _unique_identifier(tree, "_sbc") if not use_runtime else None
    inline_hash_alias = _unique_identifier(tree, "_sbh") if strong_xor and not use_runtime else None
    inline_cache_imported = False
    inline_hash_imported = False
    compact_encoding_used = False
    compact_bytes_alias = _unique_identifier(tree, "_sbb")
    helpers: List[str] = []
    runtime_used = False
    if license_public_key is not None:
        occupied = {
            node.id for node in ast.walk(tree) if isinstance(node, ast.Name)
        }
        occupied.update(aliases.values())
        guard_index = 1
        while f"v{guard_index}" in occupied:
            guard_index += 1
        helpers.append(render_license_guard(
            license_public_key,
            license_filename=license_file_name,
            product=license_product,
            entrypoint=f"v{guard_index}",
        ))

    if encode_strings:
        if future_annotations:
            warnings.append("String encoding was skipped because 'from __future__ import annotations' is present.")
        else:
            protected = _docstring_nodes(tree) | _pattern_constant_nodes(tree) | _fstring_constant_nodes(tree)
            helper_small = _unique_identifier(tree, "_sb_text_s") if strong_xor and runtime_alias is None else None
            encoder = _LiteralEncoder(
                _unique_identifier(tree, "_sb_text"), "decode_text", protected,
                encoding_rounds, runtime_alias, "text", strong_xor, compact_bytes_alias,
                helper_small,
            )
            tree = encoder.visit(tree)
            compact_encoding_used = compact_encoding_used or encoder.used
            runtime_used = runtime_used or (encoder.used and runtime_alias is not None)
            if encoder.used and runtime_alias is None:
                helper = encoder.helper
                if not inline_cache_imported:
                    helpers.append(f"import functools as {inline_cache_alias}")
                    inline_cache_imported = True
                if strong_xor:
                    if encoder.strong_used:
                        if not inline_hash_imported:
                            helpers.append(f"import hashlib as {inline_hash_alias}")
                            inline_hash_imported = True
                        helpers.append(_inline_xor_helper_source(helper, inline_hash_alias, inline_cache_alias, "text", compact_bytes_alias))
                    if encoder.small_used:
                        helpers.append(_legacy_literal_helper_source(encoder.helper_small, inline_cache_alias, "text", compact_bytes_alias))
                else:
                    helpers.append(_legacy_literal_helper_source(helper, inline_cache_alias, "text", compact_bytes_alias))

    if encode_numbers:
        protected = _pattern_constant_nodes(tree)
        if future_annotations:
            protected |= _annotation_constant_nodes(tree)
        helper_small = _unique_identifier(tree, "_sb_number_s") if strong_xor and runtime_alias is None else None
        encoder = _LiteralEncoder(
            _unique_identifier(tree, "_sb_number"), "decode_int", protected,
            encoding_rounds, runtime_alias, "number", strong_xor, compact_bytes_alias,
            helper_small,
        )
        tree = encoder.visit(tree)
        compact_encoding_used = compact_encoding_used or encoder.used
        runtime_used = runtime_used or (encoder.used and runtime_alias is not None)
        if encoder.used and runtime_alias is None:
            helper = encoder.helper
            if not inline_cache_imported:
                helpers.append(f"import functools as {inline_cache_alias}")
                inline_cache_imported = True
            if strong_xor:
                if encoder.strong_used:
                    if not inline_hash_imported:
                        helpers.append(f"import hashlib as {inline_hash_alias}")
                        inline_hash_imported = True
                    helpers.append(_inline_xor_helper_source(helper, inline_hash_alias, inline_cache_alias, "number", compact_bytes_alias))
                if encoder.small_used:
                    helpers.append(_legacy_literal_helper_source(encoder.helper_small, inline_cache_alias, "number", compact_bytes_alias))
            else:
                helpers.append(_legacy_literal_helper_source(helper, inline_cache_alias, "number", compact_bytes_alias))

    if encode_bytes:
        protected = _pattern_constant_nodes(tree)
        if future_annotations:
            protected |= _annotation_constant_nodes(tree)
        helper_small = _unique_identifier(tree, "_sb_bytes_s") if strong_xor and runtime_alias is None else None
        encoder = _LiteralEncoder(
            _unique_identifier(tree, "_sb_bytes"), "decode_bytes", protected,
            encoding_rounds, runtime_alias, "bytes", strong_xor, compact_bytes_alias,
            helper_small,
        )
        tree = encoder.visit(tree)
        compact_encoding_used = compact_encoding_used or encoder.used
        runtime_used = runtime_used or (encoder.used and runtime_alias is not None)
        if encoder.used and runtime_alias is None:
            helper = encoder.helper
            if not inline_cache_imported:
                helpers.append(f"import functools as {inline_cache_alias}")
                inline_cache_imported = True
            if strong_xor:
                if encoder.strong_used:
                    if not inline_hash_imported:
                        helpers.append(f"import hashlib as {inline_hash_alias}")
                        inline_hash_imported = True
                    helpers.append(_inline_xor_helper_source(helper, inline_hash_alias, inline_cache_alias, "bytes", compact_bytes_alias))
                if encoder.small_used:
                    helpers.append(_legacy_literal_helper_source(encoder.helper_small, inline_cache_alias, "bytes", compact_bytes_alias))
            else:
                helpers.append(_legacy_literal_helper_source(helper, inline_cache_alias, "bytes", compact_bytes_alias))

    if encode_floats:
        protected = _pattern_constant_nodes(tree)
        if future_annotations:
            protected |= _annotation_constant_nodes(tree)
        helper_small = _unique_identifier(tree, "_sb_float_s") if strong_xor and runtime_alias is None else None
        encoder = _LiteralEncoder(
            _unique_identifier(tree, "_sb_float"), "decode_float", protected,
            encoding_rounds, runtime_alias, "float", strong_xor, compact_bytes_alias,
            helper_small,
        )
        tree = encoder.visit(tree)
        compact_encoding_used = compact_encoding_used or encoder.used
        runtime_used = runtime_used or (encoder.used and runtime_alias is not None)
        if encoder.used and runtime_alias is None:
            helper = encoder.helper
            if not inline_cache_imported:
                helpers.append(f"import functools as {inline_cache_alias}")
                inline_cache_imported = True
            if strong_xor:
                if encoder.strong_used:
                    if not inline_hash_imported:
                        helpers.append(f"import hashlib as {inline_hash_alias}")
                        inline_hash_imported = True
                    helpers.append(_inline_xor_helper_source(helper, inline_hash_alias, inline_cache_alias, "float", compact_bytes_alias))
                if encoder.small_used:
                    helpers.append(_legacy_literal_helper_source(encoder.helper_small, inline_cache_alias, "float", compact_bytes_alias))
            else:
                helpers.append(_legacy_literal_helper_source(helper, inline_cache_alias, "float", compact_bytes_alias))

    if compact_encoding_used:
        helpers.insert(0, f"import builtins as {compact_bytes_alias}")
    if helpers or runtime_used or aliases or compact_encoding_used:
        _insert_preamble(tree, helpers, runtime_alias if runtime_used else None, aliases)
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
