"""Build the optional platform-specific native runtime extension."""
from __future__ import annotations

import tempfile
import sysconfig
from pathlib import Path
from typing import Union

PathLike = Union[str, Path]


def build_native_runtime(output_dir: PathLike) -> Path:
    """Compile the native XOR decoder extension (.pyd/.so)."""
    return _build_extension(output_dir, "native_runtime.c", "_satanobf_runtime")


def build_vm_runtime(output_dir: PathLike) -> Path:
    """Reuse a matching prebuilt VM extension, or compile it for this interpreter."""
    destination = Path(output_dir).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    extension_suffix = sysconfig.get_config_var("EXT_SUFFIX")
    if extension_suffix:
        existing = destination / f"_satanobf_vm{extension_suffix}"
        if existing.is_file():
            return existing
    return _build_extension(destination, "vm_runtime.c", "_satanobf_vm")


def _build_extension(output_dir: PathLike, source_name: str, module_name: str) -> Path:
    """Build a packaged C extension and return its platform-specific file."""
    try:
        from setuptools import Distribution, Extension
    except ImportError as exc:
        raise RuntimeError("Native runtime building requires setuptools. Install it with: python -m pip install setuptools") from exc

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
    matches = [path for path in matches if any(path.name.endswith(suffix) for suffix in extension_suffixes)]
    if not matches:
        raise RuntimeError("The compiler finished but no native runtime extension was produced.")
    return matches[0]
