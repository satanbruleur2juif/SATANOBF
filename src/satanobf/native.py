"""Build platform-specific native runtime extensions."""
from __future__ import annotations

import importlib.util
import sys
import tempfile
import sysconfig
from pathlib import Path
from typing import Union

from .version import SVM2_FORMAT_VERSION

PathLike = Union[str, Path]


def _vm_runtime_is_loadable(extension: Path) -> bool:
    if not extension.is_file() or extension.is_symlink() or extension.stat().st_size == 0:
        return False
    spec = importlib.util.spec_from_file_location("_satanobf_vm", str(extension))
    if spec is None or spec.loader is None:
        return False
    previous = sys.modules.get("_satanobf_vm")
    try:
        module = importlib.util.module_from_spec(spec)
        sys.modules["_satanobf_vm"] = module
        spec.loader.exec_module(module)
        return callable(getattr(module, "__satanobf_exec__", None))
    except (ImportError, OSError, RuntimeError, TypeError):
        return False
    finally:
        if previous is None:
            sys.modules.pop("_satanobf_vm", None)
        else:
            sys.modules["_satanobf_vm"] = previous


def build_native_runtime(output_dir: PathLike) -> Path:
    return _build_extension(output_dir, "native_runtime.c", "_satanobf_runtime")


def build_vm_runtime(output_dir: PathLike) -> Path:
    destination = Path(output_dir).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    extension_suffix = sysconfig.get_config_var("EXT_SUFFIX")
    if extension_suffix:
        existing = destination / f"_satanobf_vm{extension_suffix}"
        legacy_sidecar = existing.with_name(existing.name + ".sha256")
        if legacy_sidecar.is_file() and not legacy_sidecar.is_symlink():
            legacy_sidecar.unlink()
        if _vm_runtime_is_loadable(existing):
            return existing

    return _build_extension(destination, "vm_runtime.c", "_satanobf_vm")


def _vm2_runtime_is_loadable(extension: Path) -> bool:
    if not extension.is_file() or extension.is_symlink() or extension.stat().st_size == 0:
        return False
    spec = importlib.util.spec_from_file_location("_satanobf_vm2", str(extension))
    if spec is None or spec.loader is None:
        return False
    previous = sys.modules.get("_satanobf_vm2")
    try:
        module = importlib.util.module_from_spec(spec)
        sys.modules["_satanobf_vm2"] = module
        spec.loader.exec_module(module)
        return (
            callable(getattr(module, "run", None))
            and getattr(module, "SVM2_FORMAT_VERSION", None) == SVM2_FORMAT_VERSION
        )
    except (ImportError, OSError, RuntimeError, TypeError):
        return False
    finally:
        if previous is None:
            sys.modules.pop("_satanobf_vm2", None)
        else:
            sys.modules["_satanobf_vm2"] = previous


def build_vm2_runtime(output_dir: PathLike) -> Path:
    destination = Path(output_dir).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    extension_suffix = sysconfig.get_config_var("EXT_SUFFIX")
    if extension_suffix:
        existing = destination / f"_satanobf_vm2{extension_suffix}"
        if _vm2_runtime_is_loadable(existing):
            return existing
    return _build_extension(destination, "vm2_runtime.c", "_satanobf_vm2")


def _build_extension(output_dir: PathLike, source_name: str, module_name: str) -> Path:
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
