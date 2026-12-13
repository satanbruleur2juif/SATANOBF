"""Portable runtime facade shipped beside obfuscated scripts.

The optional native extension accelerates byte decoding. The Python fallback
keeps output runnable on platforms where a compiled extension is unavailable.
"""
from __future__ import annotations

try:
    from _satanobf_runtime import xor_bytes as _native_xor_bytes
except ImportError:  # pragma: no cover - depends on the target machine
    _native_xor_bytes = None


def xor_bytes(data: bytes, keys: tuple[int, ...] | list[int]) -> bytes:
    """Apply the configured XOR rounds and return decoded bytes."""
    if _native_xor_bytes is not None:
        return _native_xor_bytes(data, tuple(keys))
    result = bytearray(data)
    for key in keys:
        value = int(key)
        if not 0 <= value <= 255:
            raise ValueError("XOR keys must be in the range 0..255")
        for index in range(len(result)):
            result[index] ^= value
    return bytes(result)


def decode_text(data: bytes | tuple[int, ...], keys: tuple[int, ...]) -> str:
    return xor_bytes(bytes(data), keys).decode("utf-8", "surrogatepass")


def decode_int(data: bytes | tuple[int, ...], keys: tuple[int, ...]) -> int:
    return int.from_bytes(xor_bytes(bytes(data), keys), "big", signed=False)


def native_available() -> bool:
    return _native_xor_bytes is not None
