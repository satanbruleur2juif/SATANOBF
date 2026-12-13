"""Command-line interface for SATANOBF."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Optional, Sequence

from . import __version__
from .core import (
    ObfuscationOptions,
    obfuscate_file,
    obfuscate_project,
    write_mapping,
    copy_project_data,
)
from .exceptions import SatanObfError


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="satanobf",
        description="AST-based Python source obfuscator.",
        epilog=(
            "Obfuscation is not encryption. Always keep an original source backup "
            "and test the generated output."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    obfuscate = subparsers.add_parser(
        "obfuscate",
        help="Obfuscate one Python file or every .py file in a directory.",
    )
    obfuscate.add_argument("input", type=Path, help="Input .py file or project directory.")
    obfuscate.add_argument(
        "-o", "--output",
        type=Path,
        default=Path("dist"),
        help="Output file path (single file) or output directory (project). Default: dist.",
    )
    obfuscate.add_argument(
        "--strings",
        action="store_true",
        help="Apply optional XOR-based string-literal transformation.",
    )
    obfuscate.add_argument(
        "--no-rename-locals",
        action="store_true",
        help="Disable conservative function-local variable renaming.",
    )
    obfuscate.add_argument(
        "--map-file",
        type=Path,
        help="Write private JSON name mappings to this path. Do not distribute this file.",
    )
    obfuscate.add_argument(
        "--copy-data",
        action="store_true",
        help="Copy non-Python project files, excluding common secret files.",
    )

    check = subparsers.add_parser("check", help="Parse and compile source files without changing them.")
    check.add_argument("input", type=Path, help="Input .py file or project directory.")

    subparsers.add_parser("info", help="Show SATANOBF version and supported transformation list.")
    return parser


def _check_path(input_path: Path) -> int:
    if not input_path.exists():
        raise SatanObfError(f"Input path does not exist: {input_path}")

    if input_path.is_file():
        paths = [input_path]
    else:
        paths = []
        for current, dirs, filenames in os.walk(input_path):
            dirs[:] = [
                name for name in dirs
                if name not in {".git", ".venv", "venv", "__pycache__", ".mypy_cache",
                                ".pytest_cache", ".ruff_cache", "build", "dist", "node_modules"}
            ]
            paths.extend(
                Path(current) / name
                for name in filenames
                if name.lower().endswith(".py")
            )
        paths.sort()
    if not paths:
        raise SatanObfError(f"No Python files found in: {input_path}")

    import tokenize

    for path in paths:
        try:
            with tokenize.open(str(path)) as stream:
                code = stream.read()
            compile(code, str(path), "exec")
        except (OSError, SyntaxError, UnicodeError) as exc:
            raise SatanObfError(f"Validation failed for '{path}': {exc}") from exc

    print(f"Validated {len(paths)} Python file(s).")
    return 0


def _run_obfuscate(args: argparse.Namespace) -> int:
    selected = ObfuscationOptions(
        rename_locals=not args.no_rename_locals,
        encode_strings=args.strings,
    )

    if not args.input.exists():
        raise SatanObfError(f"Input path does not exist: {args.input}")

    if args.input.is_file():
        if args.output.exists() and args.output.is_dir():
            destination = args.output / args.input.name
        elif args.output.suffix.lower() == ".py":
            destination = args.output
        else:
            destination = args.output / args.input.name

        result = obfuscate_file(args.input, destination, options=selected)
        results = {args.input.name: result}
        print(f"Created: {destination}")
    elif args.input.is_dir():
        results = obfuscate_project(args.input, args.output, options=selected)
        print(f"Created {len(results)} Python file(s) in: {args.output}")
        if args.copy_data:
            copied = copy_project_data(args.input, args.output)
            print(f"Copied {copied} non-Python data file(s).")
    else:
        raise SatanObfError(f"Unsupported input path: {args.input}")

    warning_count = 0
    for filename, result in sorted(results.items()):
        for warning in result.warnings:
            warning_count += 1
            print(f"WARNING [{filename}]: {warning}", file=sys.stderr)

    if args.map_file:
        write_mapping(args.map_file, results)
        print(f"Private mapping written to: {args.map_file}")
        print("WARNING: keep the mapping file private; do not include it in public builds.")

    print(f"SATANOBF {__version__} finished. Warnings: {warning_count}.")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "obfuscate":
            return _run_obfuscate(args)
        if args.command == "check":
            return _check_path(args.input)
        if args.command == "info":
            print(f"SATANOBF {__version__}")
            print("Transforms: conservative local renaming, optional XOR string literals, AST re-emission.")
            print("Output: standard Python source; no SATANOBF runtime dependency.")
            return 0
        parser.error("Unknown command.")
    except SatanObfError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
