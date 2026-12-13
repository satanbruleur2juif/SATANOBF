"""Build platform-specific native runtime extensions."""
from __future__ import annotations

import hashlib
import hmac
import tempfile
import sysconfig
from pathlib import Path
from typing import Union

PathLike = Union[str, Path]


def _checksum_path(extension: Path) -> Path:
    return extension.with_name(extension.name + ".sha256")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_checksum(extension: Path) -> Path:
    sidecar = _checksum_path(extension)
    with sidecar.open("w", encoding="ascii", newline="\n") as stream:
        stream.write(f"{_sha256_file(extension)}  {extension.name}\n")
    return sidecar


def _checksum_matches(extension: Path) -> bool:
    sidecar = _checksum_path(extension)
    if not extension.is_file() or extension.is_symlink() or not sidecar.is_file() or sidecar.is_symlink():
        return False
    try:
        parts = sidecar.read_text(encoding="ascii").strip().split()
        if len(parts) != 2 or parts[1] != extension.name:
            return False
        expected = parts[0].lower()
        if len(expected) != 64 or any(ch not in "0123456789abcdef" for ch in expected):
            return False
        return hmac.compare_digest(_sha256_file(extension), expected)
    except (OSError, UnicodeError):
        return False


def build_native_runtime(output_dir: PathLike) -> Path:
    """Compile the native XOR decoder extension (.pyd/.so)."""
    return _build_extension(output_dir, "native_runtime.c", "_satanobf_runtime")


def build_vm_runtime(output_dir: PathLike) -> Path:
    """Reuse only a checksum-matching VM runtime, otherwise build from source."""
    destination = Path(output_dir).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    extension_suffix = sysconfig.get_config_var("EXT_SUFFIX")
    if extension_suffix:
        existing = destination / f"_satanobf_vm{extension_suffix}"
        if existing.is_file() and _checksum_matches(existing):
            return existing

    extension = _build_extension(destination, "vm_runtime.c", "_satanobf_vm")
    _write_checksum(extension)
    if not _checksum_matches(extension):
        raise RuntimeError("The newly built VM runtime failed its SHA-256 sidecar verification.")
    return extension


def _build_extension(output_dir: PathLike, source_name: str, module_name: str) -> Path:
    """Build a packaged C extension and return its platform-specific file."""
    try:
        from setuptools import Distribution, Extension
    except ImportError as exc:
        raise RuntimeError(
            "Native runtime building requires setuptools. Install it with: "
            "python -m pip install setuptools"
        ) from exc

    destination = Path(output_dir).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).with_name(source_name)
    if not source.is_file():
        raise FileNotFoundError(f"Native runtime C source is missing: {source}")

    with tempfile.TemporaryDirectory(prefix="satanobf-native-") as temp_dir:
        distribution = Distribution({
            "name": f"satanobf-{module_name}",
            "ext_modules": [Extension(module_name, [str(source)])],
        })
        command = distribution.get_command_obj("build_ext")
        command.build_lib = str(destination)
        command.build_temp = str(Path(temp_dir) / "build")
        command.force = True
        distribution.run_command("build_ext")

    extension_suffix = sysconfig.get_config_var("EXT_SUFFIX")
    if extension_suffix:
        expected = destination / f"{module_name}{extension_suffix}"
        if expected.is_file():
            return expected

    matches = sorted(destination.glob(f"{module_name}*"))
    extension_suffixes = (".pyd", ".so", ".dylib")
    matches = [
        path for path in matches
        if any(path.name.endswith(suffix) for suffix in extension_suffixes)
    ]
    if not matches:
        raise RuntimeError("The compiler finished but no native runtime extension was produced.")
    return matches[0]
