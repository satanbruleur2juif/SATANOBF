"""Optional Cython compilation and Themida post-protection for one Python module."""
from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Tuple, Union


def build_cython_module(
    source: str,
    output_dir: Union[Path, str],
    *,
    optimization: int = 3,
) -> Tuple[str, Path]:
    """Compile a complete transformed .py module to a Cython extension."""
    if optimization not in range(4):
        raise ValueError("Cython optimization must be between 0 and 3.")
    try:
        from Cython.Build import cythonize
        from setuptools import Distribution, Extension
    except ImportError as exc:
        raise RuntimeError(
            "Native Cython compilation requires Cython. Install it with: "
            "python -m pip install 'satanobf[native]'"
        ) from exc

    import secrets
    import sysconfig

    destination = Path(output_dir).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    module_name = f"_satanobf_native_{secrets.token_hex(6)}"
    suffix = sysconfig.get_config_var("EXT_SUFFIX")
    if not suffix:
        raise RuntimeError("This Python installation does not expose an extension suffix.")

    if os.name == "nt":
        optimization_flags = ([], ["/O1"], ["/O2"], ["/O2"])[optimization]
    else:
        optimization_flags = (["-O0"], ["-O1"], ["-O2"], ["-O3"])[optimization]

    original_cwd = Path.cwd()
    with tempfile.TemporaryDirectory(prefix="satanobf-cython-") as temp_name:
        temp = Path(temp_name)
        try:
            # Relative source/build paths keep MSVC from mirroring long absolute
            # temporary paths into its object and import-library locations.
            os.chdir(temp)
            source_file = Path(f"{module_name}.py")
            source_file.write_text(source, encoding="utf-8")
            extension = Extension(
                module_name,
                [source_file.name],
                extra_compile_args=optimization_flags,
            )
            extensions = cythonize(
                [extension],
                compiler_directives={
                    "language_level": 3,
                    "binding": True,
                    "embedsignature": False,
                    "emit_code_comments": False,
                },
                build_dir="cython-generated",
                quiet=True,
                force=True,
            )
            distribution = Distribution({
                "name": f"satanobf-protected-{module_name}",
                "ext_modules": extensions,
            })
            command = distribution.get_command_obj("build_ext")
            command.build_lib = str(destination)
            command.build_temp = "build"
            command.force = True
            distribution.run_command("build_ext")
        finally:
            os.chdir(original_cwd)

    binary = destination / f"{module_name}{suffix}"
    if not binary.is_file() or binary.stat().st_size == 0:
        raise RuntimeError("Cython completed without producing the expected extension.")
    return module_name, binary


def render_cython_loader(module_name: str, binary: Union[Path, str]) -> str:
    """Render a .py entrypoint that imports and exposes its companion extension."""
    path = Path(binary)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return (
        "# SATANOBF Cython-compiled module loader\n"
        "import hashlib as _sbh\n"
        "import importlib.util as _sbu\n"
        "import sys as _sbs\n"
        "from pathlib import Path as _sbp\n"
        f"_sbn = {module_name!r}\n"
        f"_sbf = _sbp(__file__).resolve().with_name({path.name!r})\n"
        "if _sbf.is_symlink() or not _sbf.is_file():\n"
        "    raise ImportError('SATANOBF compiled module is missing or invalid')\n"
        "if _sbh.sha256(_sbf.read_bytes()).hexdigest() != "
        f"{digest!r}:\n"
        "    raise ImportError('SATANOBF compiled module integrity check failed')\n"
        "_sbspec = _sbu.spec_from_file_location(_sbn, str(_sbf))\n"
        "if _sbspec is None or _sbspec.loader is None:\n"
        "    raise ImportError('SATANOBF compiled module cannot be loaded')\n"
        "_sbm = _sbu.module_from_spec(_sbspec)\n"
        "_sbs.modules[_sbn] = _sbm\n"
        "_sbm.__dict__['__name__'] = __name__\n"
        "_sbm.__dict__['__file__'] = __file__\n"
        "_sbm.__dict__['__package__'] = __package__\n"
        "try:\n"
        "    _sbspec.loader.exec_module(_sbm)\n"
        "except BaseException:\n"
        "    _sbs.modules.pop(_sbn, None)\n"
        "    raise\n"
        "for _sbk, _sbv in vars(_sbm).items():\n"
        "    if _sbk not in {'__name__', '__file__', '__package__', '__loader__', '__spec__', '__builtins__'}:\n"
        "        globals()[_sbk] = _sbv\n"
    )


def protect_with_themida(
    binary: Union[Path, str],
    executable: Union[Path, str],
    project: Union[Path, str],
) -> Path:
    """Run Themida's documented /protect workflow on a compiled Windows extension."""
    if os.name != "nt":
        raise RuntimeError("Themida integration is supported only on Windows.")
    source = Path(binary).resolve()
    tool = Path(executable).resolve()
    project_file = Path(project).resolve()
    if not source.is_file() or source.suffix.lower() != ".pyd":
        raise RuntimeError("Themida input must be an existing compiled Windows .pyd.")
    if not tool.is_file():
        raise FileNotFoundError(f"Themida executable not found: {tool}")
    if not project_file.is_file():
        raise FileNotFoundError(f"Themida project file not found: {project_file}")

    with tempfile.TemporaryDirectory(prefix="satanobf-themida-") as temp_name:
        protected = Path(temp_name) / source.name
        command = [
            str(tool), "/protect", str(project_file),
            "/inputfile", str(source),
            "/outputfile", str(protected),
            "/shareconsole",
        ]
        completed = subprocess.run(command, cwd=str(tool.parent), check=False)
        if completed.returncode != 0:
            raise RuntimeError(
                f"Themida failed with exit code {completed.returncode}; "
                "check the Themida project and its configured protection settings."
            )
        if not protected.is_file() or protected.stat().st_size == 0:
            raise RuntimeError("Themida reported success but produced no protected .pyd.")
        with protected.open("rb") as stream:
            if stream.read(2) != b"MZ":
                raise RuntimeError("Themida output is not a valid Windows PE image.")
        os.replace(protected, source)
    return source
