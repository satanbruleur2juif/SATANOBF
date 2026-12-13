"""Binary bootstrap payloads for SATANOBF's native CPython runtime.

The payload format is a compact, versioned binary container. Its keyed BLAKE2s
stream is an obfuscation layer, not a promise of cryptographic confidentiality:
the seed ships with the client-side payload.
"""
from __future__ import annotations

import hashlib
import marshal
import secrets
import zlib
from dataclasses import dataclass
from pathlib import Path

MAGIC = b"SOBFVM01"
HEADER_PREFIX_SIZE = 89
HEADER_SIZE = 121
MAX_PAYLOAD_SIZE = 64 * 1024 * 1024
MAX_PLAIN_SIZE = 128 * 1024 * 1024

FLAG_XOR = 0x01
FLAG_ZLIB = 0x02
FLAG_INTEGRITY = 0x04


@dataclass(frozen=True)
class VMPayload:
    data: bytes
    seed: bytes
    digest: bytes
    compressed: bool
    xor_enabled: bool
    nonce: bytes
    tag: bytes
    blob: bytes


def _derive_key(seed: bytes, nonce: bytes, purpose: bytes) -> bytes:
    if len(seed) != 32 or len(nonce) != 16:
        raise ValueError("Invalid SATANOBF key material")
    context = b"SATANOBF/v1/" + purpose + b"/" + nonce
    return hashlib.blake2s(context, key=seed, digest_size=32).digest()


def _keystream(seed: bytes, nonce: bytes, length: int) -> bytes:
    """Derive a nonce-separated BLAKE2s stream with a 64-bit block counter."""
    key = _derive_key(seed, nonce, b"stream")
    output = bytearray()
    counter = 0
    while len(output) < length:
        block_input = b"SATANOBF/v1/block/" + nonce + counter.to_bytes(8, "big")
        output.extend(hashlib.blake2s(block_input, key=key, digest_size=32).digest())
        counter += 1
        if counter >= 1 << 64:
            raise ValueError("SATANOBF payload exceeds the stream counter limit")
    return bytes(output[:length])


def _xor_payload(data: bytes, seed: bytes, nonce: bytes) -> bytes:
    stream = _keystream(seed, nonce, len(data))
    return bytes(value ^ stream[index] for index, value in enumerate(data))


def create_vm_payload(
    source: str,
    filename: str,
    *,
    xor_enabled: bool = True,
    compressed: bool = True,
    anti_tamper: bool = True,
) -> VMPayload:
    """Compile source and wrap it in a versioned, binary bootstrap container.

    The original host path is intentionally not stored in code-object metadata.
    """
    del filename  # Never embed the caller's local filesystem path in co_filename.
    code = compile(source, "<satanobf>", "exec", dont_inherit=True)
    raw = marshal.dumps(code)
    if len(raw) > MAX_PLAIN_SIZE:
        raise ValueError(f"VM payload exceeds the {MAX_PLAIN_SIZE}-byte unpacked limit")

    packed = zlib.compress(raw, level=9) if compressed else raw
    if len(packed) > MAX_PAYLOAD_SIZE:
        raise ValueError(f"VM payload exceeds the {MAX_PAYLOAD_SIZE}-byte packed limit")

    seed = secrets.token_bytes(32)
    nonce = secrets.token_bytes(16)
    flags = 0
    if xor_enabled:
        flags |= FLAG_XOR
    if compressed:
        flags |= FLAG_ZLIB
    if anti_tamper:
        flags |= FLAG_INTEGRITY

    data = _xor_payload(packed, seed, nonce) if xor_enabled else packed
    digest = hashlib.sha256(raw).digest() if anti_tamper else bytes(32)
    prefix = MAGIC + bytes((flags,)) + nonce + seed + digest

    if anti_tamper:
        auth_key = _derive_key(seed, nonce, b"auth")
        tag = hashlib.blake2s(prefix + data, key=auth_key, digest_size=32).digest()
    else:
        tag = bytes(32)

    blob = prefix + tag + data
    return VMPayload(
        data=data,
        seed=seed,
        digest=digest,
        compressed=compressed,
        xor_enabled=xor_enabled,
        nonce=nonce,
        tag=tag,
        blob=blob,
    )


def _bytes_literal(value: bytes) -> str:
    """Render a byte buffer as byte values (base-256), without Base64 text."""
    if not value:
        return "bytes()"
    chunks = []
    for offset in range(0, len(value), 24):
        row = ", ".join(str(byte) for byte in value[offset:offset + 24])
        chunks.append("    " + row)
    return "bytes((\n" + ",\n".join(chunks) + "\n))"


def render_vm_loader(
    payload: VMPayload,
    runtime_filename: str,
    runtime_sha256: str,
) -> str:
    """Render a compact bootstrap that verifies and loads its companion .pyd."""
    if Path(runtime_filename).name != runtime_filename or not runtime_filename:
        raise ValueError("Runtime filename must be a plain filename")
    if len(runtime_sha256) != 64 or any(ch not in "0123456789abcdef" for ch in runtime_sha256):
        raise ValueError("Runtime SHA-256 must be a 64-character lowercase hex digest")

    return (
        "# SATANOBF protected bootstrap - keep the matching native runtime beside this file\n"
        "import hashlib as _h\n"
        "import importlib.util as _u\n"
        "import sys as _s\n"
        "from pathlib import Path as _p\n"
        f"_r = _p(__file__).resolve().with_name({runtime_filename!r})\n"
        "if not _r.is_file() or _r.is_symlink() or _r.stat().st_size > 64 * 1024 * 1024:\n"
        "    raise ImportError('SATANOBF native runtime is missing or invalid')\n"
        f"if _h.sha256(_r.read_bytes()).hexdigest() != {runtime_sha256!r}:\n"
        "    raise ImportError('SATANOBF native runtime integrity check failed')\n"
        "_q = _u.spec_from_file_location('_satanobf_vm', str(_r))\n"
        "if _q is None or _q.loader is None:\n"
        "    raise ImportError('SATANOBF native runtime could not be loaded')\n"
        "_m = _u.module_from_spec(_q)\n"
        "_s.modules['_satanobf_vm'] = _m\n"
        "try:\n"
        "    _q.loader.exec_module(_m)\n"
        "except BaseException:\n"
        "    _s.modules.pop('_satanobf_vm', None)\n"
        "    raise\n"
        f"_m.__satanobf__(__name__, __file__, {_bytes_literal(payload.blob)})\n"
    )
