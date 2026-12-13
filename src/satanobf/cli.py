"""Command-line interface for SATANOBF."""
from __future__ import annotations

import argparse
import os
import py_compile
import sys
import tokenize
from pathlib import Path
from typing import Optional, Sequence

from . import __version__
from .core import ObfuscationOptions, obfuscate_file, obfuscate_project, write_mapping, copy_project_data
from .exceptions import SatanObfError

LEVELS = {
    1: (False, False, 1),  # local renaming only
    2: (True, False, 1),   # + XOR strings
    3: (True, True, 1),    # + XOR integer literals
    4: (True, True, 2),    # two XOR rounds
    5: (True, True, 3),    # three XOR rounds
}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="satanobf",
        description="AST-based Python source obfuscator.",
        epilog="Obfuscation is not encryption. Keep a clean backup and test generated output.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subs = parser.add_subparsers(dest="command", required=True)

    obf = subs.add_parser("obfuscate", help="Obfuscate a .py file or a project directory.")
    obf.add_argument("input", type=Path, help="Input Python file or project directory.")
    obf.add_argument("-o", "--output", type=Path, default=Path("dist"),
                     help="Output .py file or directory (default: dist).")
    obf.add_argument("-l", "--level", type=int, choices=range(1, 6), default=3,
                     help="Obfuscation level 1-5 (default: 3).")
    obf.add_argument("--no-rename-locals", action="store_true",
                     help="Disable local variable renaming.")
    obf.add_argument("--strings", action="store_true", help="Force XOR string encoding on.")
    obf.add_argument("--numbers", action="store_true", help="Force integer encoding on.")
    obf.add_argument("--map-file", type=Path, help="Write the private reverse-name mapping JSON.")
    obf.add_argument("--copy-data", action="store_true", help="Copy non-Python data files (opt-in).")
    obf.add_argument("--pyc", action="store_true",
                     help="Also compile output to version-specific .pyc (not stronger security).")

    check = subs.add_parser("check", help="Syntax-check Python files without modifying them.")
    check.add_argument("input", type=Path)
    subs.add_parser("info", help="Show version and available transformations.")
    return parser


def _selected_options(args: argparse.Namespace) -> ObfuscationOptions:
    strings, numbers, rounds = LEVELS[args.level]
    return ObfuscationOptions(
        rename_locals=not args.no_rename_locals,
        encode_strings=strings or args.strings,
        encode_numbers=numbers or args.numbers,
        encoding_rounds=rounds,
    )


def _compile_pyc(source_file: Path) -> Path:
    cache = source_file.parent / "__pycache__"
    cache.mkdir(parents=True, exist_ok=True)
    target = cache / f"{source_file.stem}.{sys.implementation.cache_tag}.pyc"
    py_compile.compile(str(source_file), cfile=str(target), doraise=True)
    return target


def _check(input_path: Path) -> int:
    if not input_path.exists():
        raise SatanObfError(f"Input does not exist: {input_path}")
    files = [input_path] if input_path.is_file() else []
    if input_path.is_dir():
        for current, dirs, names in os.walk(input_path):
            dirs[:] = [d for d in dirs if d not in {".git", ".venv", "venv", "__pycache__", "build", "dist", "node_modules"}]
            files.extend(Path(current) / name for name in names if name.lower().endswith(".py"))
    files.sort()
    if not files:
        raise SatanObfError(f"No Python files found in: {input_path}")
    for file in files:
        with tokenize.open(str(file)) as stream:
            compile(stream.read(), str(file), "exec")
    print(f"Validated {len(files)} Python file(s).")
    return 0


def _run_obfuscate(args: argparse.Namespace) -> int:
    if not args.input.exists():
        raise SatanObfError(f"Input does not exist: {args.input}")
    selected = _selected_options(args)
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
        if args.pyc:
            print(f"Compiled: {_compile_pyc(destination)}")
    elif args.input.is_dir():
        results = obfuscate_project(args.input, args.output, options=selected)
        print(f"Created {len(results)} Python file(s) in: {args.output}")
        if args.pyc:
            for relative in sorted(results):
                print(f"Compiled: {_compile_pyc(args.output / relative)}")
        if args.copy_data:
            print(f"Copied {copy_project_data(args.input, args.output)} non-Python data file(s).")
    else:
        raise SatanObfError(f"Unsupported input: {args.input}")

    for filename, result in sorted(results.items()):
        for warning in result.warnings:
            print(f"WARNING [{filename}]: {warning}", file=sys.stderr)
    if args.map_file:
        write_mapping(args.map_file, results)
        print(f"Private mapping written: {args.map_file}")
    total = sum(len(result.mapping) for result in results.values())
    print(f"SATANOBF {__version__} finished | level={args.level} | mapped scopes={total}")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "obfuscate":
            return _run_obfuscate(args)
        if args.command == "check":
            return _check(args.input)
        if args.command == "info":
            print(f"SATANOBF {__version__}")
            print("Levels: 1=local rename, 2=+XOR strings, 3=+XOR integers, 4=2 rounds, 5=3 rounds.")
            print("Optional: --pyc creates ordinary Python bytecode in __pycache__.")
            return 0
    except (SatanObfError, OSError, py_compile.PyCompileError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
