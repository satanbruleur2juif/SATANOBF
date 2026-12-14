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


def render_license_guard(
    public_key: bytes,
    *,
    license_filename: str = "SATANOBF.license",
    product: str = "SATANOBF protected script",
) -> str:
    """Create an inline guard; only the publisher's public key is embedded."""
    if len(public_key) != 32:
        raise LicenseError("Embedded Ed25519 public key must be 32 bytes.")
    if not license_filename or Path(license_filename).name != license_filename:
        raise LicenseError("License filename must be a plain filename beside the script.")

    import secrets
    fn = f"_satanobf_license_check_{secrets.token_hex(4)}"
    return f'''
def {fn}():
    import base64 as _sl_b64
    import hashlib as _sl_hash
    import hmac as _sl_hmac
    import json as _sl_json
    import os as _sl_os
    import platform as _sl_platform
    import sys as _sl_sys
    import uuid as _sl_uuid
    from datetime import datetime as _sl_datetime, timezone as _sl_timezone
    from pathlib import Path as _sl_path
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as _sl_ed25519
    except ImportError as _sl_error:
        raise RuntimeError("This protected script requires: python -m pip install cryptography") from _sl_error

    def _sl_machine_id():
        _raw = ""
        if _sl_os.name == "nt":
            try:
                import winreg as _sl_winreg
                with _sl_winreg.OpenKey(_sl_winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as _sl_key:
                    _raw = str(_sl_winreg.QueryValueEx(_sl_key, "MachineGuid")[0])
            except (OSError, ImportError):
                _raw = ""
        elif _sl_sys.platform.startswith("linux"):
            for _candidate in (_sl_path("/etc/machine-id"), _sl_path("/var/lib/dbus/machine-id")):
                try:
                    _raw = _candidate.read_text(encoding="ascii").strip()
                except (OSError, UnicodeError):
                    continue
                if _raw:
                    break
        if not _raw:
            _raw = f"{{_sl_platform.node()}}|{{_sl_uuid.getnode():012x}}"
        _material = f"{{_sl_platform.system()}}|{{_sl_platform.machine()}}|{{_raw.strip().lower()}}".encode("utf-8", "surrogatepass")
        return _sl_hash.sha256(b"SATANOBF-MACHINE-V1\\0" + _material).hexdigest()

    _license_path = _sl_path(__file__).resolve().with_name({license_filename!r})
    if _license_path.is_symlink() or not _license_path.is_file() or _license_path.stat().st_size > 65536:
        raise RuntimeError("SATANOBF license file is missing or invalid.")
    try:
        _document = _sl_json.loads(_license_path.read_text(encoding="utf-8"))
        _payload = _document["payload"]
        _signature = _sl_b64.b64decode(_document["signature"], validate=True)
        _public = _sl_ed25519.from_public_bytes(bytes.fromhex({public_key.hex()!r}))
        _canonical = _sl_json.dumps(_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        _public.verify(_signature, _canonical)
        if _payload.get("schema") != {SCHEMA!r} or _payload.get("product") != {product!r}:
            raise ValueError("License product does not match.")
        _now = _sl_datetime.now(_sl_timezone.utc)
        _issued = _sl_datetime.fromisoformat(str(_payload["issued_at"]).replace("Z", "+00:00"))
        if _issued.tzinfo is None or _issued > _now.replace(microsecond=0):
            raise ValueError("Invalid license issue date.")
        _expires = _payload.get("expires_at")
        if _expires:
            _expiry = _sl_datetime.fromisoformat(str(_expires).replace("Z", "+00:00"))
            if _expiry.tzinfo is None or _now >= _expiry:
                raise ValueError("License expired.")
        _bound = _payload.get("machine_id")
        if _bound and not _sl_hmac.compare_digest(str(_bound), _sl_machine_id()):
            raise ValueError("License machine does not match.")
    except Exception as _sl_error:
        raise RuntimeError("SATANOBF license verification failed: " + str(_sl_error)) from _sl_error

{fn}()

'''.lstrip()
