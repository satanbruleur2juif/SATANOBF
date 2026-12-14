"""Authenticated, encrypted VM payloads for SATANOBF."""
from __future__ import annotations

import marshal
import secrets
import zlib
from dataclasses import dataclass
from pathlib import Path

MAGIC = b"SOBFVM02"
MAX_PAYLOAD_SIZE = 64 * 1024 * 1024
MAX_PLAIN_SIZE = 128 * 1024 * 1024
FLAG_ZLIB = 0x01


@dataclass(frozen=True)
class VMPayload:
    data: bytes
    key: bytes
    nonce: bytes
    aad: bytes
    compressed: bool
    blob: bytes


def _bytes_literal(value: bytes) -> str:
    if not value:
        return "bytes()"
    chunks = []
    for offset in range(0, len(value), 24):
        chunks.append("    " + ", ".join(str(byte) for byte in value[offset:offset + 24]))
    return "bytes((\n" + ",\n".join(chunks) + "\n))"


def _text_literal(value: str) -> str:
    return _bytes_literal(value.encode("ascii")) + ".decode()"


def create_vm_payload(
    source: str,
    filename: str,
    *,
    compressed: bool = True,
) -> VMPayload:
    del filename
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise RuntimeError(
            "AES-256-GCM VM protection requires cryptography. "
            "Install it with: python -m pip install 'satanobf[protect]'"
        ) from exc

    code = compile(source, "<satanobf>", "exec", dont_inherit=True)
    raw = marshal.dumps(code)
    if len(raw) > MAX_PLAIN_SIZE:
        raise ValueError(f"VM payload exceeds the {MAX_PLAIN_SIZE}-byte unpacked limit")

    packed = zlib.compress(raw, level=9) if compressed else raw
    if len(packed) > MAX_PAYLOAD_SIZE:
        raise ValueError(f"VM payload exceeds the {MAX_PAYLOAD_SIZE}-byte packed limit")

    key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    flags = FLAG_ZLIB if compressed else 0
    aad = MAGIC + bytes((flags,))
    encrypted = AESGCM(key).encrypt(nonce, packed, aad)
    blob = aad + nonce + encrypted

    return VMPayload(
        data=encrypted,
        key=key,
        nonce=nonce,
        aad=aad,
        compressed=compressed,
        blob=blob,
    )


def render_vm_loader(
    payload: VMPayload,
    runtime_relative_path: str,
    runtime_sha256: str,
) -> str:
    relative = runtime_relative_path.replace("\\", "/")
    parts = tuple(part for part in relative.split("/") if part)
    if (
        not parts
        or relative.startswith("/")
        or any(part in {".", ""} for part in relative.split("/"))
    ):
        raise ValueError("Runtime path must be a non-empty relative path")
    if len(runtime_sha256) != 64 or any(
        char not in "0123456789abcdef" for char in runtime_sha256
    ):
        raise ValueError("Runtime digest must be a 64-character lowercase hex digest")
    if len(payload.key) != 32 or len(payload.nonce) != 12:
        raise ValueError("Invalid encrypted payload key or nonce")
    if not payload.blob.startswith(MAGIC):
        raise ValueError("Unsupported SATANOBF encrypted payload format")

    mask = secrets.randbelow(255) + 1
    hidden_key = bytes(value ^ mask for value in payload.key)
    encrypted_literal = _bytes_literal(payload.data)
    key_literal = _bytes_literal(hidden_key)
    nonce_literal = _bytes_literal(payload.nonce)
    aad_literal = _bytes_literal(payload.aad)
    digest_literal = _bytes_literal(bytes.fromhex(runtime_sha256))
    importlib_literal = _text_literal("importlib")
    crypto_module_literal = _text_literal(
        "cryptography.hazmat.primitives.ciphers.aead"
    )
    aes_name_literal = _text_literal("AESGCM")
    path_module_literal = _text_literal("pathlib")
    hash_module_literal = _text_literal("hashlib")
    hash_name_literal = _text_literal("sha256")
    util_module_literal = _text_literal("importlib.util")
    sys_module_literal = _text_literal("sys")
    runtime_module_literal = _text_literal("_satanobf_vm")
    exec_name_literal = _text_literal("__satanobf_exec__")

    lines = [
        f"v1 = __import__({importlib_literal})",
        f"v2 = v1.import_module({crypto_module_literal})",
        f"v3 = getattr(v2, {aes_name_literal})",
        f"v4 = bytes((v5 ^ {mask} for v5 in {key_literal}))",
        f"v6 = v3(v4).decrypt({nonce_literal}, {encrypted_literal}, {aad_literal})",
    ]

    if payload.compressed:
        zlib_module_literal = _text_literal("zlib")
        lines.extend([
            f"v7 = v1.import_module({zlib_module_literal}).decompressobj()",
            f"v8 = v7.decompress(v6, {MAX_PLAIN_SIZE + 1})",
            f"if len(v8) > {MAX_PLAIN_SIZE} or not v7.eof or v7.unconsumed_tail or v7.unused_data:",
            "    raise RuntimeError('Invalid protected payload')",
        ])
    else:
        lines.append("v8 = v6")
        lines.extend([
            f"if len(v8) > {MAX_PLAIN_SIZE}:",
            "    raise RuntimeError('Invalid protected payload')",
        ])

    lines.extend([
        f"v9 = v1.import_module({path_module_literal}).Path(__file__).resolve().parent.joinpath(*{parts!r})",
        "if not v9.is_file() or v9.is_symlink() or v9.stat().st_size > 67108864:",
        "    raise ImportError('Protected runtime is missing or invalid')",
        f"v10 = v1.import_module({hash_module_literal})",
        f"v11 = getattr(v10, {hash_name_literal})(v9.read_bytes()).digest()",
        f"if v11 != {digest_literal}:",
        "    raise ImportError('Protected runtime verification failed')",
        f"v12 = v1.import_module({util_module_literal})",
        f"v13 = v12.spec_from_file_location({runtime_module_literal}, str(v9))",
        "if v13 is None or v13.loader is None:",
        "    raise ImportError('Protected runtime cannot be loaded')",
        "v14 = v12.module_from_spec(v13)",
        f"v15 = v1.import_module({sys_module_literal})",
        f"v15.modules[{runtime_module_literal}] = v14",
        "try:",
        "    v13.loader.exec_module(v14)",
        "except BaseException:",
        f"    v15.modules.pop({runtime_module_literal}, None)",
        "    raise",
        f"getattr(v14, {exec_name_literal})(__name__, __file__, v8)",
    ])
    return "\n".join(lines) + "\n"
