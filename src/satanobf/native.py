"""Build the optional platform-specific native runtime extension."""
from __future__ import annotations

import tempfile
import sysconfig
from pathlib import Path
from typing import Union

PathLike = Union[str, Path]


def build_native_runtime(output_dir: PathLike) -> Path:
    """Compile the runtime decoder as a CPython extension (.pyd/.so)."""
    try:
        from setuptools import Distribution, Extension
    except ImportError as exc:
        raise RuntimeError("Native runtime building requires setuptools. Install it with: python -m pip install setuptools") from exc

    destination = Path(output_dir).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).with_name("native_runtime.c")
    if not source.is_file():
        raise FileNotFoundError(f"Native runtime C source is missing: {source}")

    with tempfile.TemporaryDirectory(prefix="satanobf-native-") as temp_dir:
        distribution = Distribution({
            "name": "satanobf-native-runtime",
            "ext_modules": [Extension("_satanobf_runtime", [str(source)])],
        })
        command = distribution.get_command_obj("build_ext")
        command.build_lib = str(destination)
        command.build_temp = str(Path(temp_dir) / "build")
        command.force = True
        distribution.run_command("build_ext")

    extension_suffix = sysconfig.get_config_var("EXT_SUFFIX")
    if extension_suffix:
        expected = destination / f"_satanobf_runtime{extension_suffix}"
        if expected.is_file():
            return expected
    matches = sorted(destination.glob("_satanobf_runtime*"))
    extension_suffixes = (".pyd", ".so", ".dylib")
    matches = [path for path in matches if any(path.name.endswith(suffix) for suffix in extension_suffixes)]
    if not matches:
        raise RuntimeError("The compiler finished but no native runtime extension was produced.")
    return matches[0]
