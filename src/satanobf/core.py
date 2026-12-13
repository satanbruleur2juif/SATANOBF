"""Public obfuscation API and file/project orchestration."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import tokenize
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

from .exceptions import InputPathError, OutputValidationError, SourceParseError
from .transform import transform_source


PathLike = Union[str, os.PathLike[str]]

_IGNORED_DIRECTORIES = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "build",
    "dist",
    "node_modules",
}


@dataclass(frozen=True)
class ObfuscationOptions:
    """Options for an obfuscation run."""

    rename_locals: bool = True
    encode_strings: bool = False


@dataclass(frozen=True)
class ObfuscationResult:
    """Result for a single source file or in-memory source string."""

    code: str
    mapping: Dict[str, Dict[str, str]]
    warnings: Tuple[str, ...] = ()


def obfuscate_source(
    source: str,
    *,
    options: Optional[ObfuscationOptions] = None,
    filename: str = "<string>",
) -> ObfuscationResult:
    """Obfuscate a source string and return validated Python source."""

    selected = options or ObfuscationOptions()
    try:
        result = transform_source(
            source,
            rename_locals=selected.rename_locals,
            encode_strings=selected.encode_strings,
            filename=filename,
        )
    except ValueError as exc:
        message = str(exc)
        if message.startswith("Unable to parse"):
            raise SourceParseError(message) from exc
        raise OutputValidationError(message) from exc

    return ObfuscationResult(
        code=result.code,
        mapping=result.mapping,
        warnings=result.warnings,
    )


def _read_python_file(path: Path) -> str:
    try:
        with tokenize.open(str(path)) as stream:
            return stream.read()
    except (OSError, UnicodeError, SyntaxError) as exc:
        raise InputPathError(f"Cannot read source file '{path}': {exc}") from exc


def _atomic_write(path: Path, content: str, source_mode: Optional[int] = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_name: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            newline="\n",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temp_name = stream.name
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())

        if source_mode is not None:
            os.chmod(temp_name, source_mode)
        os.replace(temp_name, path)
    except OSError:
        if temp_name:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
        raise


def obfuscate_file(
    input_path: PathLike,
    output_path: PathLike,
    *,
    options: Optional[ObfuscationOptions] = None,
) -> ObfuscationResult:
    """Obfuscate one .py file and atomically write the output."""

    source_path = Path(input_path)
    destination = Path(output_path)

    if not source_path.exists() or not source_path.is_file():
        raise InputPathError(f"Input file does not exist: {source_path}")
    if source_path.suffix.lower() != ".py":
        raise InputPathError(f"Input must be a .py file: {source_path}")
    if source_path.resolve() == destination.resolve():
        raise InputPathError("Output file must not overwrite the original source file.")

    source = _read_python_file(source_path)
    result = obfuscate_source(source, options=options, filename=str(source_path))

    try:
        mode = source_path.stat().st_mode & 0o777
        _atomic_write(destination, result.code, mode)
    except OSError as exc:
        raise InputPathError(f"Cannot write output file '{destination}': {exc}") from exc

    return result


def _iter_python_files(root: Path, output_root: Path):
    output_resolved = output_root.resolve()
    for current, dirs, filenames in os.walk(root):
        current_path = Path(current)
        dirs[:] = [
            name for name in dirs
            if name not in _IGNORED_DIRECTORIES
            and not (current_path / name).resolve().is_relative_to(output_resolved)
        ]
        for filename in sorted(filenames):
            path = current_path / filename
            if path.suffix.lower() == ".py" and not path.is_symlink():
                yield path


def obfuscate_project(
    input_path: PathLike,
    output_dir: PathLike,
    *,
    options: Optional[ObfuscationOptions] = None,
) -> Dict[str, ObfuscationResult]:
    """Obfuscate every Python file in a directory while preserving its layout."""

    source_root = Path(input_path)
    destination_root = Path(output_dir)

    if not source_root.exists() or not source_root.is_dir():
        raise InputPathError(f"Input directory does not exist: {source_root}")
    if source_root.resolve() == destination_root.resolve():
        raise InputPathError("Output directory must not be the same as the input directory.")

    files = list(_iter_python_files(source_root, destination_root))
    if not files:
        raise InputPathError(f"No Python files were found in: {source_root}")

    results: Dict[str, ObfuscationResult] = {}
    for source_file in files:
        relative = source_file.relative_to(source_root)
        target_file = destination_root / relative
        results[relative.as_posix()] = obfuscate_file(
            source_file,
            target_file,
            options=options,
        )
    return results


def write_mapping(path: PathLike, results: Dict[str, ObfuscationResult]) -> None:
    """Write a private reverse-name mapping file.

    Keep this file separate from public distributions. It contains original
    local identifiers and can reduce the benefit of obfuscation if disclosed.
    """

    payload = {
        "tool": "SATANOBF",
        "format_version": 1,
        "files": {
            filename: result.mapping
            for filename, result in sorted(results.items())
            if result.mapping
        },
    }
    destination = Path(path)
    try:
        _atomic_write(destination, json.dumps(payload, indent=2, sort_keys=True) + "\n")
        try:
            os.chmod(destination, 0o600)
        except OSError:
            pass
    except OSError as exc:
        raise InputPathError(f"Cannot write mapping file '{destination}': {exc}") from exc


def copy_project_data(input_path: PathLike, output_dir: PathLike) -> int:
    """Copy non-Python project data files, excluding common secrets and caches.

    This is opt-in because copying arbitrary project files can accidentally
    publish credentials or private configuration.
    """

    source_root = Path(input_path)
    destination_root = Path(output_dir)
    if not source_root.exists() or not source_root.is_dir():
        raise InputPathError(f"Input directory does not exist: {source_root}")
    if source_root.resolve() == destination_root.resolve():
        raise InputPathError("Output directory must not be the same as the input directory.")

    secret_names = {"id_rsa", "id_ed25519"}
    secret_suffixes = {".pem", ".key", ".p12", ".pfx", ".ppk", ".jks", ".keystore", ".pyc", ".pyo"}
    output_resolved = destination_root.resolve()
    copied = 0
    for current, dirs, filenames in os.walk(source_root):
        current_path = Path(current)
        dirs[:] = [
            name for name in dirs
            if name not in _IGNORED_DIRECTORIES
            and not (current_path / name).resolve().is_relative_to(output_resolved)
        ]
        for filename in filenames:
            source_file = current_path / filename
            if source_file.suffix.lower() == ".py" or source_file.is_symlink():
                continue
            lower_name = filename.lower()
            if (
                lower_name in secret_names
                or lower_name == ".env"
                or lower_name.startswith(".env.")
                or source_file.suffix.lower() in secret_suffixes
            ):
                continue
            relative = source_file.relative_to(source_root)
            target = destination_root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source_file, target)
            copied += 1
    return copied
