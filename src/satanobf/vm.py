"""Versioned VM payloads and compact generated loaders for SATANOBF."""
from __future__ import annotations

import hashlib
import marshal
import secrets
import zlib
from dataclasses import dataclass
from typing import Optional

MAGIC = b"SOBFVM02"
XOR_MAGIC = b"SOBFXOR2"
MAX_PAYLOAD_SIZE = 64 * 1024 * 1024
MAX_PLAIN_SIZE = 128 * 1024 * 1024
FLAG_XOR = 0x01
FLAG_ZLIB = 0x02
FLAG_INTEGRITY = 0x04


@dataclass(frozen=True)
class VMPayload:
    data: bytes
    key: Optional[bytes]
    nonce: bytes
    aad: bytes
    compressed: bool
    blob: bytes
    xor_enabled: bool = False
    password_based: bool = False


def _derive_key(seed: bytes, nonce: bytes, purpose: bytes) -> bytes:
    if len(seed) != 32 or len(nonce) != 16:
        raise ValueError("Invalid SATANOBF key material")
    context = b"SATANOBF/v2/" + purpose + b"/" + nonce
    return hashlib.blake2s(context, key=seed, digest_size=32).digest()


def _keystream(seed: bytes, nonce: bytes, length: int) -> bytes:
    if length < 0 or length >= 1 << 64:
        raise ValueError("Invalid SATANOBF stream length")
    key = _derive_key(seed, nonce, b"stream")
    length_bytes = length.to_bytes(8, "big")
    output = bytearray()
    counter = 0
    while len(output) < length:
        block_input = (
            b"SATANOBF/v2/block/" + nonce + length_bytes
            + counter.to_bytes(8, "big")
        )
        output.extend(hashlib.blake2s(block_input, key=key, digest_size=32).digest())
        counter += 1
        if counter >= 1 << 64:
            raise ValueError("SATANOBF payload exceeds the stream counter limit")
    return bytes(output[:length])


def _xor_payload(data: bytes, seed: bytes, nonce: bytes) -> bytes:
    stream = _keystream(seed, nonce, len(data))
    return bytes(value ^ stream[index] for index, value in enumerate(data))


def _base512_encode(data: bytes) -> str:
    """Encode bytes into 9-bit symbols using the 512-codepoint private-use alphabet."""
    accumulator = 0
    bit_count = 0
    output: list[str] = []
    for value in data:
        accumulator = (accumulator << 8) | value
        bit_count += 8
        while bit_count >= 9:
            bit_count -= 9
            output.append(chr(0xE000 + ((accumulator >> bit_count) & 0x1FF)))
            accumulator &= (1 << bit_count) - 1
    if bit_count:
        output.append(chr(0xE000 + ((accumulator << (9 - bit_count)) & 0x1FF)))
    return "".join(output)


def _base512_decode(value: str, expected_length: int) -> bytes:
    if expected_length < 0:
        raise ValueError("Invalid Base512 output length")
    output = bytearray()
    accumulator = 0
    bit_count = 0
    for character in value:
        symbol = ord(character) - 0xE000
        if symbol < 0 or symbol > 0x1FF:
            raise ValueError("Invalid Base512 symbol")
        accumulator = (accumulator << 9) | symbol
        bit_count += 9
        while bit_count >= 8:
            bit_count -= 8
            output.append((accumulator >> bit_count) & 0xFF)
            accumulator &= (1 << bit_count) - 1
    if bit_count and accumulator:
        raise ValueError("Invalid Base512 padding")
    if len(output) == expected_length + 1 and output[-1] == 0:
        del output[-1]
    if len(output) != expected_length:
        raise ValueError("Invalid Base512 payload length")
    return bytes(output)


def create_vm_payload(
    source: str,
    filename: str,
    *,
    compressed: bool = True,
    xor_enabled: bool = False,
    encryption_password: Optional[bytes] = None,
) -> VMPayload:
    del filename
    if xor_enabled and encryption_password is not None:
        raise ValueError("Password-derived encryption cannot be combined with --xor")
    if encryption_password is not None and not encryption_password:
        raise ValueError("Encryption password cannot be empty")

    code = compile(source, "<satanobf>", "exec", dont_inherit=True)
    raw = marshal.dumps(code)
    if len(raw) > MAX_PLAIN_SIZE:
        raise ValueError(f"VM payload exceeds the {MAX_PLAIN_SIZE}-byte unpacked limit")

    packed = zlib.compress(raw, level=9) if compressed else raw
    if len(packed) > MAX_PAYLOAD_SIZE:
        raise ValueError(f"VM payload exceeds the {MAX_PAYLOAD_SIZE}-byte packed limit")

    if xor_enabled:
        seed = secrets.token_bytes(32)
        nonce = secrets.token_bytes(16)
        flags = FLAG_XOR | FLAG_INTEGRITY | (FLAG_ZLIB if compressed else 0)
        digest = hashlib.sha256(raw).digest()
        prefix = XOR_MAGIC + bytes((flags,)) + nonce + seed + digest
        encrypted = _xor_payload(packed, seed, nonce)
        auth_key = _derive_key(seed, nonce, b"auth")
        tag = hashlib.blake2s(prefix + encrypted, key=auth_key, digest_size=32).digest()
        blob = prefix + tag + encrypted
        return VMPayload(
            data=encrypted,
            key=seed,
            nonce=nonce,
            aad=prefix + tag,
            compressed=compressed,
            blob=blob,
            xor_enabled=True,
        )

    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise RuntimeError(
            "AES-256-GCM VM protection requires cryptography. "
            "Install it with: python -m pip install 'satanobf[protect]'"
        ) from exc

    nonce = secrets.token_bytes(12)
    flags = FLAG_ZLIB if compressed else 0
    password_based = encryption_password is not None
    if password_based:
        try:
            from argon2.low_level import Type, hash_secret_raw
        except ImportError as exc:
            raise RuntimeError(
                "Password-derived AES-256-GCM requires argon2-cffi. "
                "Install it with: python -m pip install 'satanobf[protect]'"
            ) from exc
        salt = secrets.token_bytes(16)
        aad = MAGIC + bytes((flags,)) + salt
        key = hash_secret_raw(
            secret=encryption_password,
            salt=salt,
            time_cost=3,
            memory_cost=65536,
            parallelism=1,
            hash_len=32,
            type=Type.ID,
        )
    else:
        salt = b""
        key = secrets.token_bytes(32)
        aad = MAGIC + bytes((flags,))
    encrypted = AESGCM(key).encrypt(nonce, packed, aad)
    blob = aad + nonce + encrypted
    return VMPayload(
        data=encrypted,
        key=None if password_based else key,
        nonce=nonce,
        aad=aad,
        compressed=compressed,
        blob=blob,
        xor_enabled=False,
        password_based=password_based,
    )


def _xor_string_expression(value: str) -> str:
    mask = secrets.randbelow(255) + 1
    encoded = tuple(byte ^ mask for byte in value.encode("utf-8"))
    return f"v1({encoded!r}, {mask})"


def render_vm_loader(
    payload: VMPayload,
    runtime_relative_path: str,
    runtime_sha256: str,
    *,
    runtime_public_key: Optional[bytes] = None,
    runtime_signature: Optional[bytes] = None,
    encryption_password_env: Optional[str] = None,
) -> str:
    relative = runtime_relative_path.replace("\\", "/")
    parts = tuple(part for part in relative.split("/") if part)
    if (
        not parts
        or relative.startswith("/")
        or any(part in {"." , ""} for part in relative.split("/"))
    ):
        raise ValueError("Runtime path must be a non-empty relative path")
    if len(runtime_sha256) != 64 or any(
        char not in "0123456789abcdef" for char in runtime_sha256
    ):
        raise ValueError("Runtime digest must be a 64-character lowercase hex digest")
    if not payload.blob:
        raise ValueError("VM payload cannot be empty")
    if payload.password_based:
        if payload.xor_enabled or payload.key is not None or len(payload.aad) != 25:
            raise ValueError("Invalid password-derived VM payload metadata")
        if not encryption_password_env or not encryption_password_env.isidentifier():
            raise ValueError("Password-derived VM loaders require a valid environment variable name")
    elif encryption_password_env is not None:
        raise ValueError("An encryption password environment variable was supplied for a non-password VM payload")
    if (runtime_public_key is None) != (runtime_signature is None):
        raise ValueError("Runtime signature requires both a public key and a signature")
    if runtime_public_key is not None and (
        len(runtime_public_key) != 32 or len(runtime_signature) != 64
    ):
        raise ValueError("Invalid Ed25519 runtime signature material")

    signature_lines = []
    if runtime_public_key is not None and runtime_signature is not None:
        signature_lines = [
            f"v25 = __import__({_xor_string_expression('cryptography.hazmat.primitives.asymmetric.ed25519')}, fromlist=({_xor_string_expression('Ed25519PublicKey')},))",
            f"v26 = getattr(v25, {_xor_string_expression('Ed25519PublicKey')}).from_public_bytes(bytes({tuple(runtime_public_key)!r}))",
            f"v26.verify(bytes({tuple(runtime_signature)!r}), bytes.fromhex(v18))",
        ]

    encoded_payload = _base512_encode(payload.blob)
    lines = [
        "v1 = lambda v2, v3: bytes((v4 ^ v3 for v4 in v2)).decode()",
        "def v5(v6, v7):",
        "    v8 = bytearray()",
        "    v9 = 0",
        "    v10 = 0",
        "    for v11 in v6:",
        "        v12 = ord(v11) - 57344",
        "        if v12 < 0 or v12 > 511:",
        f"            raise ValueError({_xor_string_expression('Invalid protected payload')})",
        "        v9 = (v9 << 9) | v12",
        "        v10 += 9",
        "        while v10 >= 8:",
        "            v10 -= 8",
        "            v8.append((v9 >> v10) & 255)",
        "            v9 &= (1 << v10) - 1",
        "    if v10 and v9:",
        f"        raise ValueError({_xor_string_expression('Invalid protected payload padding')})",
        "    if len(v8) == v7 + 1 and v8[-1] == 0:",
        "        del v8[-1]",
        "    if len(v8) != v7:",
        f"        raise ValueError({_xor_string_expression('Invalid protected payload length')})",
        "    return bytes(v8)",
        f"v13 = v5({encoded_payload!r}, {len(payload.blob)})",
        f"v14 = __import__({_xor_string_expression('pathlib')}, fromlist=({_xor_string_expression('Path')},))",
        f"v15 = getattr(v14, {_xor_string_expression('Path')})",
        f"v16 = v15(__file__).resolve().parent.joinpath(*{_xor_string_expression(relative)}.split('/'))",
        "if not v16.is_file() or v16.is_symlink() or v16.stat().st_size > 67108864:",
        f"    raise ImportError({_xor_string_expression('Protected runtime is missing or invalid')})",
        f"v17 = __import__({_xor_string_expression('hashlib')})",
        f"v18 = getattr(v17, {_xor_string_expression('sha256')})(v16.read_bytes()).hexdigest()",
        f"if v18 != {_xor_string_expression(runtime_sha256)}:",
        f"    raise ImportError({_xor_string_expression('Protected runtime verification failed')})",
        *signature_lines,
        f"v19 = __import__({_xor_string_expression('importlib.util')}, fromlist=({_xor_string_expression('spec_from_file_location')},))",
        f"v20 = {_xor_string_expression('_satanobf_vm')}",
        f"v21 = v19.spec_from_file_location(v20, str(v16))",
        "if v21 is None or v21.loader is None:",
        f"    raise ImportError({_xor_string_expression('Protected runtime cannot be loaded')})",
        "v22 = v19.module_from_spec(v21)",
        f"v23 = __import__({_xor_string_expression('sys')})",
        "v24 = v23.modules",
        "v24[v20] = v22",
        "try:",
        "    v21.loader.exec_module(v22)",
        "except BaseException:",
        "    v24.pop(v20, None)",
        "    raise",
    ]

    if payload.xor_enabled:
        lines.extend([
            f"getattr(v22, {_xor_string_expression('__satanobf__')})(__name__, __file__, v13)",
        ])
    else:
        if payload.password_based:
            lines.extend([
                f"v25 = __import__({_xor_string_expression('os')})",
                f"v26 = getattr(v25, {_xor_string_expression('environ')}).get({_xor_string_expression(encryption_password_env)})",
                f"if not v26: raise RuntimeError({_xor_string_expression('Required decryption secret is missing')})",
                f"v27 = __import__({_xor_string_expression('argon2.low_level')}, fromlist=({_xor_string_expression('hash_secret_raw')}, {_xor_string_expression('Type')}))",
                f"v28 = getattr(v27, {_xor_string_expression('hash_secret_raw')})(v26.encode('utf-8'), v13[9:25], time_cost=3, memory_cost=65536, parallelism=1, hash_len=32, type=getattr(v27, {_xor_string_expression('Type')}).ID)",
                f"v29 = __import__({_xor_string_expression('cryptography.hazmat.primitives.ciphers.aead')}, fromlist=({_xor_string_expression('AESGCM')},))",
                f"v30 = getattr(v29, {_xor_string_expression('AESGCM')})(v28)",
                "v30 = v30.decrypt(v13[25:37], v13[37:], v13[:25])",
            ])
        else:
            if payload.key is None:
                raise ValueError("AES VM payload is missing its embedded key")
            mask = secrets.randbelow(255) + 1
            hidden_key = bytes(value ^ mask for value in payload.key)
            lines.extend([
                f"v25 = v5({_base512_encode(hidden_key)!r}, {len(hidden_key)})",
                f"v26 = bytes((v27 ^ {mask} for v27 in v25))",
                f"v27 = __import__({_xor_string_expression('cryptography.hazmat.primitives.ciphers.aead')}, fromlist=({_xor_string_expression('AESGCM')},))",
                f"v28 = getattr(v27, {_xor_string_expression('AESGCM')})(v26)",
                "v30 = v28.decrypt(v13[9:21], v13[21:], v13[:9])",
            ])
        if payload.compressed:
            lines.extend([
                f"v31 = __import__({_xor_string_expression('zlib')}).decompressobj()",
                "v32 = v31.decompress(v30, 134217729)",
                "if len(v32) > 134217728 or not v31.eof or v31.unconsumed_tail or v31.unused_data:",
                f"    raise RuntimeError({_xor_string_expression('Invalid protected payload')})",
                "v30 = v32",
            ])
        else:
            lines.extend([
                "if len(v30) > 134217728:",
                f"    raise RuntimeError({_xor_string_expression('Invalid protected payload')})",
            ])
        lines.append(
            f"getattr(v22, {_xor_string_expression('__satanobf_exec__')})(__name__, __file__, v30)"
        )
    return "\n".join(lines) + "\n"
