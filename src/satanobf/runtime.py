"""Portable runtime facade shipped beside obfuscated scripts."""

from hashlib import blake2s
from typing import Tuple, Union

try:
    from _satanobf_runtime import xor_bytes as _native_xor_bytes
except ImportError:  # pragma: no cover - depends on the target machine
    _native_xor_bytes = None


def _keystream(seed: bytes, length: int) -> bytes:
    if len(seed) != 32:
        raise ValueError("Runtime seed must contain exactly 32 bytes")
    output = bytearray()
    counter = 0
    while len(output) < length:
        output.extend(blake2s(counter.to_bytes(8, "big"), key=seed, digest_size=32).digest())
        counter += 1
    return bytes(output[:length])


def xor_bytes(data: Union[bytes, Tuple[int, ...]], seed: Union[bytes, Tuple[int, ...]]) -> bytes:
    payload = bytes(data)
    key = bytes(seed)
    mask = _keystream(key, len(payload))
    if _native_xor_bytes is not None:
        return _native_xor_bytes(payload, mask)
    return bytes(value ^ mask[index] for index, value in enumerate(payload))


def decode_text(data: Union[bytes, Tuple[int, ...]], seed: Union[bytes, Tuple[int, ...]]) -> str:
    return xor_bytes(data, seed).decode("utf-8", "surrogatepass")


def decode_int(data: Union[bytes, Tuple[int, ...]], seed: Union[bytes, Tuple[int, ...]]) -> int:
    return int.from_bytes(xor_bytes(data, seed), "big", signed=False)


def decode_bytes(data: Union[bytes, Tuple[int, ...]], seed: Union[bytes, Tuple[int, ...]]) -> bytes:
    return xor_bytes(data, seed)


def decode_float(data: Union[bytes, Tuple[int, ...]], seed: Union[bytes, Tuple[int, ...]]) -> float:
    return float.fromhex(xor_bytes(data, seed).decode("ascii"))


def native_available() -> bool:
    return _native_xor_bytes is not None
