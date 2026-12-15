"""Portable runtime facade shipped beside obfuscated scripts."""

from functools import lru_cache
from hashlib import blake2s
from typing import Tuple, Union

try:
    from _satanobf_runtime import xor_bytes as _native_xor_bytes
except ImportError:  # pragma: no cover - depends on the target machine
    _native_xor_bytes = None


def _keystream(seed: bytes, length: int, nonce: bytes = b"") -> bytes:
    if len(seed) != 32:
        raise ValueError("Runtime seed must contain exactly 32 bytes")
    output = bytearray()
    prefix = (
        b"SATANOBF-XOR-V2\x00" + nonce + length.to_bytes(8, "big")
        if nonce else b""
    )
    counter = 0
    while len(output) < length:
        counter_bytes = counter.to_bytes(8, "big")
        material = prefix + counter_bytes if nonce else counter_bytes
        output.extend(blake2s(material, key=seed, digest_size=32).digest())
        counter += 1
    return bytes(output[:length])


def xor_bytes(
    data: Union[bytes, Tuple[int, ...]],
    seed: Union[bytes, Tuple[int, ...]],
    nonce: Union[bytes, Tuple[int, ...]] = b"",
) -> bytes:
    payload = bytes(data)
    key = bytes(seed)
    iv = bytes(nonce)
    mask = _keystream(key, len(payload), iv)
    if _native_xor_bytes is not None:
        return _native_xor_bytes(payload, mask)
    return bytes(value ^ mask[index] for index, value in enumerate(payload))


@lru_cache(maxsize=None)
def decode_text(data: Union[bytes, Tuple[int, ...]], seed: Union[bytes, Tuple[int, ...]], nonce: Union[bytes, Tuple[int, ...]] = b"") -> str:
    return xor_bytes(data, seed, nonce).decode("utf-8", "surrogatepass")


@lru_cache(maxsize=None)
def decode_int(data: Union[bytes, Tuple[int, ...]], seed: Union[bytes, Tuple[int, ...]], nonce: Union[bytes, Tuple[int, ...]] = b"") -> int:
    return int.from_bytes(xor_bytes(data, seed, nonce), "big", signed=False)


@lru_cache(maxsize=None)
def decode_bytes(data: Union[bytes, Tuple[int, ...]], seed: Union[bytes, Tuple[int, ...]], nonce: Union[bytes, Tuple[int, ...]] = b"") -> bytes:
    return xor_bytes(data, seed, nonce)


@lru_cache(maxsize=None)
def decode_float(data: Union[bytes, Tuple[int, ...]], seed: Union[bytes, Tuple[int, ...]], nonce: Union[bytes, Tuple[int, ...]] = b"") -> float:
    return float.fromhex(xor_bytes(data, seed, nonce).decode("ascii"))


def native_available() -> bool:
    return _native_xor_bytes is not None
