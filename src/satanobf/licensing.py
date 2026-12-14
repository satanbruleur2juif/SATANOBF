"""Offline Ed25519 licensing for SATANOBF-protected Python modules."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import platform
import re
import sys
import uuid
from datetime import date, datetime, time, timezone
from pathlib import Path
from typing import Iterable, Optional, Union

SCHEMA = "satanobf-license-v1"
_MACHINE_RE = re.compile(r"^[0-9a-f]{64}$")


class LicenseError(ValueError):
    """Raised when a license or key is invalid."""


def _canonical(payload: dict) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def _crypto():
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
        return serialization, Ed25519PrivateKey, Ed25519PublicKey
    except ImportError as exc:
        raise LicenseError(
            "Licensing requires cryptography. Install with: "
            "python -m pip install 'satanobf[license]'"
        ) from exc


def load_public_key(path: Union[Path, str]) -> bytes:
    serialization, _, Ed25519PublicKey = _crypto()
    try:
        key = serialization.load_pem_public_key(Path(path).read_bytes())
    except (OSError, ValueError, TypeError) as exc:
        raise LicenseError(f"Cannot read Ed25519 public key: {path}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise LicenseError("The supplied public key is not an Ed25519 key.")
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _read_private_key(path: Union[Path, str], password: Optional[str]):
    serialization, Ed25519PrivateKey, _ = _crypto()
    password_bytes = password.encode("utf-8") if password is not None else None
    try:
        key = serialization.load_pem_private_key(
            Path(path).read_bytes(), password=password_bytes
        )
    except (OSError, ValueError, TypeError) as exc:
        raise LicenseError(
            "Cannot load private key. Check its path and password."
        ) from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise LicenseError("The supplied private key is not an Ed25519 key.")
    return key


def generate_keypair(
    private_path: Union[Path, str],
    public_path: Union[Path, str],
    *,
    password: Optional[str] = None,
    force: bool = False,
) -> tuple[Path, Path]:
    serialization, Ed25519PrivateKey, _ = _crypto()
    private_file, public_file = Path(private_path), Path(public_path)
    if private_file.resolve() == public_file.resolve():
        raise LicenseError("Private and public keys must use different files.")
    if not force and (private_file.exists() or public_file.exists()):
        raise LicenseError("A key file already exists. Use --force to replace it.")
    private_file.parent.mkdir(parents=True, exist_ok=True)
    public_file.parent.mkdir(parents=True, exist_ok=True)

    private_key = Ed25519PrivateKey.generate()
    encryption = (
        serialization.BestAvailableEncryption(password.encode("utf-8"))
        if password is not None else serialization.NoEncryption()
    )
    private_file.write_bytes(private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        encryption,
    ))
    public_file.write_bytes(private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    try:
        os.chmod(private_file, 0o600)
    except OSError:
        pass
    return private_file, public_file


def sign_runtime_hash(
    runtime_sha256: str,
    private_key_path: Union[Path, str],
    *,
    password: Optional[str] = None,
) -> tuple[bytes, bytes]:
    """Sign a runtime SHA-256 digest and return its raw public key and signature."""
    if len(runtime_sha256) != 64 or any(
        character not in "0123456789abcdef" for character in runtime_sha256
    ):
        raise LicenseError("Runtime digest must be a 64-character lowercase hex digest.")
    serialization, _, _ = _crypto()
    private_key = _read_private_key(private_key_path, password)
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    signature = private_key.sign(bytes.fromhex(runtime_sha256))
    return public_key, signature


def _machine_material() -> str:
    raw = ""
    if os.name == "nt":
        try:
            import winreg
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography"
            ) as key:
                raw = str(winreg.QueryValueEx(key, "MachineGuid")[0])
        except (OSError, ImportError):
            raw = ""
    elif sys.platform.startswith("linux"):
        for candidate in (Path("/etc/machine-id"), Path("/var/lib/dbus/machine-id")):
            try:
                raw = candidate.read_text(encoding="ascii").strip()
            except (OSError, UnicodeError):
                continue
            if raw:
                break
    if not raw:
        raw = f"{platform.node()}|{uuid.getnode():012x}"
    return raw.strip().lower()


def get_machine_id() -> str:
    material = (
        f"{platform.system()}|{platform.machine()}|{_machine_material()}"
    ).encode("utf-8", "surrogatepass")
    return hashlib.sha256(b"SATANOBF-MACHINE-V1\0" + material).hexdigest()


def _parse_expiry(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    try:
        if len(value) == 10:
            day = date.fromisoformat(value)
            moment = datetime.combine(day, time(23, 59, 59), tzinfo=timezone.utc)
        else:
            moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
            moment = moment.astimezone(timezone.utc)
    except ValueError as exc:
        raise LicenseError(
            "Invalid expiry. Use YYYY-MM-DD or an ISO-8601 timestamp."
        ) from exc
    return moment.isoformat(timespec="seconds").replace("+00:00", "Z")


def issue_license(
    private_key_path: Union[Path, str],
    output_path: Union[Path, str],
    *,
    product: str,
    machine_id: Optional[str] = None,
    expires: Optional[str] = None,
    subject: Optional[str] = None,
    features: Iterable[str] = (),
    password: Optional[str] = None,
) -> Path:
    if not product.strip():
        raise LicenseError("Product name cannot be empty.")
    if machine_id is not None and not _MACHINE_RE.fullmatch(machine_id.lower()):
        raise LicenseError("Machine ID must be the 64-character value from license machine-id.")
    private_key = _read_private_key(private_key_path, password)
    issued = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    clean_features = sorted({item.strip() for item in features if item.strip()})
    payload = {
        "schema": SCHEMA,
        "license_id": str(uuid.uuid4()),
        "product": product.strip(),
        "subject": subject.strip() if subject and subject.strip() else None,
        "issued_at": issued,
        "expires_at": _parse_expiry(expires),
        "machine_id": machine_id.lower() if machine_id else None,
        "features": clean_features,
    }
    document = {
        "payload": payload,
        "signature": base64.b64encode(private_key.sign(_canonical(payload))).decode("ascii"),
    }
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return target


def verify_license(
    license_path: Union[Path, str],
    public_key_path: Union[Path, str],
    *,
    machine_id: Optional[str] = None,
    product: Optional[str] = None,
) -> dict:
    _, _, Ed25519PublicKey = _crypto()
    try:
        key_bytes = load_public_key(public_key_path)
        document = json.loads(Path(license_path).read_text(encoding="utf-8"))
        payload = document["payload"]
        signature = base64.b64decode(document["signature"], validate=True)
        if not isinstance(payload, dict) or payload.get("schema") != SCHEMA:
            raise LicenseError("Unsupported license format.")
        Ed25519PublicKey.from_public_bytes(key_bytes).verify(
            signature, _canonical(payload)
        )
    except LicenseError:
        raise
    except Exception as exc:
        raise LicenseError("License signature or file is invalid.") from exc

    now = datetime.now(timezone.utc)
    try:
        issued = datetime.fromisoformat(str(payload["issued_at"]).replace("Z", "+00:00"))
        if issued.tzinfo is None or issued > now.replace(microsecond=0):
            raise LicenseError("License issue date is invalid or in the future.")
        expiry_value = payload.get("expires_at")
        if expiry_value:
            expiry = datetime.fromisoformat(str(expiry_value).replace("Z", "+00:00"))
            if expiry.tzinfo is None or now >= expiry:
                raise LicenseError("License has expired.")
    except (KeyError, ValueError, TypeError) as exc:
        raise LicenseError("License dates are invalid.") from exc

    if product is not None and not hmac.compare_digest(str(payload.get("product", "")), product):
        raise LicenseError("License is for a different product.")
    licensed_machine = payload.get("machine_id")
    if licensed_machine:
        current_machine = machine_id or get_machine_id()
        if not _MACHINE_RE.fullmatch(str(licensed_machine)):
            raise LicenseError("License machine binding is malformed.")
        if not hmac.compare_digest(str(licensed_machine), current_machine):
            raise LicenseError("License is activated for a different machine.")
    return payload


def _bytes_literal(value: bytes) -> str:
    if not value:
        return "bytes()"
    return "bytes((" + ", ".join(str(byte) for byte in value) + "))"


def _text_literal(value: str) -> str:
    return _bytes_literal(value.encode("ascii")) + ".decode()"


def render_license_guard(
    public_key: bytes,
    *,
    license_filename: str = "SATANOBF.license",
    product: str = "SATANOBF protected script",
    entrypoint: str = "v1",
) -> str:
    if len(public_key) != 32:
        raise LicenseError("Invalid embedded verification material.")
    if not license_filename or Path(license_filename).name != license_filename:
        raise LicenseError("License filename must be a plain filename beside the script.")
    if not entrypoint.isidentifier():
        raise LicenseError("Invalid generated entrypoint identifier.")

    import secrets

    mask = secrets.randbelow(255) + 1
    hidden = bytes(value ^ mask for value in public_key)
    importlib_name = _text_literal("importlib")
    crypto_module = _text_literal(
        "cryptography.hazmat.primitives.asymmetric.ed25519"
    )
    verify_type = _text_literal("Ed25519PublicKey")
    base64_module = _text_literal("base64")
    json_module = _text_literal("json")
    hmac_module = _text_literal("hmac")
    hashlib_module = _text_literal("hashlib")
    os_module = _text_literal("os")
    platform_module = _text_literal("platform")
    sys_module = _text_literal("sys")
    uuid_module = _text_literal("uuid")
    datetime_module = _text_literal("datetime")
    pathlib_module = _text_literal("pathlib")
    machine_registry = _text_literal(r"SOFTWARE\Microsoft\Cryptography")
    machine_path_one = _text_literal("/etc/machine-id")
    machine_path_two = _text_literal("/var/lib/dbus/machine-id")
    schema_literal = repr(SCHEMA)
    machine_prefix_literal = _bytes_literal(b"SATANOBF-MACHINE-V1" + bytes((0,)))
    hash_name_literal = _text_literal("sha256")
    hex_name_literal = _text_literal("hexdigest")

    lines = [
        f"def {entrypoint}():",
        f"    v1 = __import__({importlib_name})",
        f"    v2 = v1.import_module({crypto_module})",
        f"    v3 = getattr(v2, {verify_type})",
        f"    v4 = bytes((v6 ^ {mask} for v6 in {_bytes_literal(hidden)}))",
        "    v5 = v3.from_public_bytes(v4)",
        f"    v7 = v1.import_module({base64_module})",
        f"    v8 = v1.import_module({json_module})",
        f"    v9 = v1.import_module({hmac_module})",
        f"    v10 = v1.import_module({hashlib_module})",
        f"    v11 = v1.import_module({os_module})",
        f"    v12 = v1.import_module({platform_module})",
        f"    v13 = v1.import_module({sys_module})",
        f"    v14 = v1.import_module({uuid_module})",
        f"    v15 = v1.import_module({datetime_module})",
        f"    v16 = v1.import_module({pathlib_module}).Path",
        "    def v27():",
        "        v29 = ''",
        "        if v11.name == 'nt':",
        "            try:",
        "                v30 = v1.import_module('winreg')",
        f"                with v30.OpenKey(v30.HKEY_LOCAL_MACHINE, {machine_registry}) as v31:",
        "                    v29 = str(v30.QueryValueEx(v31, 'MachineGuid')[0])",
        "            except (OSError, ImportError):",
        "                v29 = ''",
        "        elif v13.platform.startswith('linux'):",
        f"            for v32 in (v16({machine_path_one}), v16({machine_path_two})):",
        "                try:",
        "                    v29 = v32.read_text(encoding='ascii').strip()",
        "                except (OSError, UnicodeError):",
        "                    continue",
        "                if v29:",
        "                    break",
        "        if not v29:",
        "            v29 = str(v12.node()) + '|' + format(v14.getnode(), '012x')",
        "        v33 = (str(v12.system()) + '|' + str(v12.machine()) + '|' + v29.strip().lower()).encode('utf-8', 'surrogatepass')",
        f"        return getattr(getattr(v10, {hash_name_literal})({machine_prefix_literal} + v33), {hex_name_literal})()",
        f"    v17 = v16(__file__).resolve().with_name({license_filename!r})",
        "    if v17.is_symlink() or not v17.is_file() or v17.stat().st_size > 65536:",
        "        raise RuntimeError('Activation file unavailable')",
        "    try:",
        "        v18 = v8.loads(v17.read_text(encoding='utf-8'))",
        "        v19 = v18['payload']",
        "        v20 = v7.b64decode(v18['signature'], validate=True)",
        "        v21 = v8.dumps(v19, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('utf-8')",
        "        v5.verify(v20, v21)",
        f"        if v19.get('schema') != {schema_literal} or v19.get('product') != {product!r}:",
        "            raise ValueError('Activation does not match')",
        "        v22 = v15.datetime.now(v15.timezone.utc)",
        "        v23 = v15.datetime.fromisoformat(str(v19['issued_at']).replace('Z', '+00:00'))",
        "        if v23.tzinfo is None or v23 > v22.replace(microsecond=0):",
        "            raise ValueError('Activation date invalid')",
        "        v24 = v19.get('expires_at')",
        "        if v24:",
        "            v25 = v15.datetime.fromisoformat(str(v24).replace('Z', '+00:00'))",
        "            if v25.tzinfo is None or v22 >= v25:",
        "                raise ValueError('Activation expired')",
        "        v26 = v19.get('machine_id')",
        "        if v26 and not v9.compare_digest(str(v26), v27()):",
        "            raise ValueError('Activation machine mismatch')",
        "    except Exception as v28:",
        "        raise RuntimeError('Activation verification failed') from v28",
        f"{entrypoint}()",
    ]
    return "\n".join(lines) + "\n"
