"""Build the portable Python loader for SATANOBF's native CPython-VM runtime.

The generated .py remains a Python file. Its program is a marshalled CPython
code object stored as a byte-oriented payload and executed by the companion
_satanobf_vm extension. This is version-specific bytecode obfuscation, not
a custom Python-compatible virtual machine.
"""
from __future__ import annotations

import hashlib
import marshal
import secrets
import zlib
from dataclasses import dataclass


@dataclass(frozen=True)
class VMPayload:
    data: bytes
    seed: bytes
    digest: bytes
    compressed: bool
    xor_enabled: bool


def _keystream(seed: bytes, length: int) -> bytes:
    output = bytearray()
    counter = 0
    while len(output) < length:
        output.extend(
            hashlib.blake2s(
                counter.to_bytes(8, "big"), key=seed, digest_size=32
            ).digest()
        )
        counter += 1
    return bytes(output[:length])


def create_vm_payload(
    source: str,
    filename: str,
    *,
    xor_enabled: bool = True,
    compressed: bool = True,
    anti_tamper: bool = True,
) -> VMPayload:
    """Compile source to a CPython code object and wrap it as binary data."""
    code = compile(source, filename, "exec", dont_inherit=True)
    raw = marshal.dumps(code)
    digest = hashlib.sha256(raw).digest() if anti_tamper else b""
    packed = zlib.compress(raw, level=9) if compressed else raw

    if xor_enabled:
        seed = secrets.token_bytes(32)
        stream = _keystream(seed, len(packed))
        data = bytes(value ^ stream[index] for index, value in enumerate(packed))
    else:
        seed = b""
        data = packed

    return VMPayload(data, seed, digest, compressed, xor_enabled)


def _bytes_literal(value: bytes) -> str:
    """Render a byte buffer as base-256 byte values, never Base64 text."""
    if not value:
        return "bytes()"
    chunks = []
    for offset in range(0, len(value), 24):
        row = ", ".join(str(byte) for byte in value[offset:offset + 24])
        chunks.append("    " + row)
    body = ",\n".join(chunks)
    return "bytes((\n" + body + "\n))"


def render_vm_loader(payload: VMPayload) -> str:
    """Create a small .py loader that delegates execution to the .pyd runtime."""
    return (
        "# SATANOBF protected Python loader - keep the companion .pyd beside this file\n"
        "import _satanobf_vm as _vm\n"
        "_vm.run(\n"
        f"    {_bytes_literal(payload.data)},\n"
        f"    {_bytes_literal(payload.seed)},\n"
        f"    {_bytes_literal(payload.digest)},\n"
        "    globals(),\n"
        f"    {payload.compressed!r},\n"
        f"    {payload.xor_enabled!r},\n"
        ")\n"
    )
