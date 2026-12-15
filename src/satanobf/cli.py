"""Command-line interface for SATANOBF."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import py_compile
import shutil
import subprocess
import sys
import tempfile
import tokenize
from pathlib import Path
from typing import Optional, Sequence

from . import __version__
from .core import ObfuscationOptions, obfuscate_file, obfuscate_project, obfuscate_source, write_mapping, copy_project_data
from .exceptions import SatanObfError
from .native import build_native_runtime, build_vm_runtime, build_vm2_runtime
from .vm import create_vm_payload, render_vm_loader
from .vm2 import VM2CompileError, compile_source as compile_vm2_source, create_vm2_payload, render_vm2_loader
from .cython_backend import build_cython_module, protect_with_themida, render_cython_loader
from .rust_backend import RustTranspileError, transpile_python_to_rust
from .licensing import (
    generate_keypair, get_machine_id, issue_license, load_public_key,
    sign_runtime_hash, verify_license,
)

LEVELS = {
    1: (False, False, 1, False),
    2: (True, False, 1, False),
    3: (True, True, 1, False),
    4: (True, True, 2, True),
    5: (True, True, 3, True),
}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="satanobf",
        description="AST-based Python source obfuscator with an optional native runtime.",
        epilog="Obfuscation is not encryption. Keep a clean backup and test generated output.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subs = parser.add_subparsers(dest="command", required=True)

    def add_obfuscation_options(command_parser: argparse.ArgumentParser, *, output_default: Optional[Path]) -> None:
        command_parser.add_argument("-o", "--output", type=Path, default=output_default,
                                    help="Output .py file or directory.")
        command_parser.add_argument("-l", "--level", type=int, choices=range(1, 6), default=3,
                                    help="Obfuscation level 1-5 (default: 3).")
        command_parser.add_argument("--no-rename-locals", action="store_true", help="Disable local variable renaming.")
        command_parser.add_argument("--rename-builtins", action="store_true", help="Alias unshadowed builtins to names such as v1 and v2.")
        command_parser.add_argument("--rename-private", action="store_true", help="Rename private functions, classes, methods and their internal arguments.")
        command_parser.add_argument("--no-rename-builtins", action="store_true", help="Disable builtin aliases, including at levels 4 and 5.")
        command_parser.add_argument("--strings", action="store_true", help="Force XOR string encoding on.")
        command_parser.add_argument("--numbers", action="store_true", help="Force integer encoding on.")
        command_parser.add_argument("--bytes", dest="encode_bytes", action="store_true",
                                    help="Encode bytes constants.")
        command_parser.add_argument("--floats", dest="encode_floats", action="store_true",
                                    help="Encode floating-point constants.")
        command_parser.add_argument("--control-flow", action="store_true",
                                    help="Invert conditional branches while preserving behavior.")
        command_parser.add_argument("--runtime", choices=("python", "native", "vm", "vm2", "none"), default="python",
                                    help="vm = legacy CPython bytecode launcher; vm2 = native SVM2 instruction interpreter (supported Python subset).")
        command_parser.add_argument("--pack", choices=("zlib", "none"), default="zlib",
                                    help="Compress VM payload before encoding it (default: zlib).")
        command_parser.add_argument("--xor", action="store_true",
                                    help="Use the native BLAKE2s-derived XOR VM format instead of AES-GCM; requires --runtime vm.")
        command_parser.add_argument("--pyc", action="store_true", help="Also compile output to ordinary Python bytecode (.pyc).")
        command_parser.add_argument("--map-file", type=Path, help="Write the private reverse-name mapping JSON.")
        command_parser.add_argument("--copy-data", action="store_true", help="Copy non-Python data files (opt-in).")
        command_parser.add_argument("--verify", action="store_true", help="Syntax-check generated Python files and confirm required native artifacts exist.")
        command_parser.add_argument("--report", nargs="?", const=Path("satanobf-report.json"), type=Path, help="Write a JSON build report (default: satanobf-report.json).")
        command_parser.add_argument("--license-public-key", type=Path, help="Embed an Ed25519 public key and require a signed license at runtime.")
        command_parser.add_argument("--runtime-signing-key", type=Path,
                                    help="Sign the native VM runtime digest with an Ed25519 private key.")
        command_parser.add_argument("--runtime-signing-password-env",
                                    help="Environment variable holding the private-key password.")
        command_parser.add_argument("--encryption-password-env", help="Derive the VM/VM2 AES-256-GCM key from this environment variable using Argon2id; set it again when running the loader.")
        command_parser.add_argument("--license-file-name", default="SATANOBF.license", help="License filename expected beside the protected script.")
        command_parser.add_argument("--license-product", default="SATANOBF protected script", help="Product identifier required in the signed license.")
        command_parser.add_argument("--compile-cython", action="store_true", help="Compile this single transformed module into a Cython native extension.")
        command_parser.add_argument("--cython-optimize", type=int, choices=range(4), default=3, help="C compiler optimization level 0-3 for --compile-cython.")
        command_parser.add_argument("--themida-exe", type=Path, help="Optional Windows Themida.exe path (requires --compile-cython and --themida-project).")
        command_parser.add_argument("--themida-project", type=Path, help="Themida project file (.tmd/.tm) configured for the generated .pyd.")
        command_parser.add_argument("--to-rust", action="store_true", help="Translate the supported Python subset into Rust source.")
        command_parser.add_argument("--compile", action="store_true", help="Compile generated Rust source with rustc into a native executable.")
        command_parser.add_argument("--rustc", type=Path, help="Optional path to rustc.")
        command_parser.add_argument("--rust-optimize", type=int, choices=range(4), default=3, help="Rust optimization level 0-3 (default: 3).")

    obf = subs.add_parser("obfuscate", help="Obfuscate a .py file or a project directory.")
    obf.add_argument("input", type=Path, help="Input Python file or project directory.")
    add_obfuscation_options(obf, output_default=Path("dist"))

    obf_all = subs.add_parser(
        "obfuscate-all",
        aliases=["all"],
        help="Obfuscate every .py file in the current folder and its subfolders.",
    )
    obf_all.add_argument(
        "--directory",
        type=Path,
        default=Path.cwd(),
        help="Folder to process (default: current working directory).",
    )
    add_obfuscation_options(obf_all, output_default=None)

    runtime = subs.add_parser("build-runtime", help="Compile the native runtime extension for this Python/platform.")
    runtime.add_argument("-o", "--output", type=Path, default=Path("dist"), help="Output directory (default: dist).")
    runtime.add_argument("--kind", choices=("native", "vm", "vm2", "both", "all"), default="native",
                         help="Build native decoder, legacy CPython VM, SVM2 interpreter, both legacy components, or all.")

    check = subs.add_parser("check", help="Check Python syntax or SVM2 compatibility without modifying files.")
    check.add_argument("input", type=Path)
    check.add_argument("--runtime", choices=("python", "vm2"), default="python",
                       help="Target runtime to validate (default: python).")
    lic = subs.add_parser("license", help="Create and verify offline Ed25519 licenses.")
    lic_sub = lic.add_subparsers(dest="license_command", required=True)
    lic_sub.add_parser("machine-id", help="Print this machine's hashed activation identifier.")

    keygen = lic_sub.add_parser("keygen", help="Generate an Ed25519 signing key pair.")
    keygen.add_argument("--private-key", type=Path, default=Path("satanobf-ed25519-private.pem"))
    keygen.add_argument("--public-key", type=Path, default=Path("satanobf-ed25519-public.pem"))
    keygen.add_argument("--password-env", help="Environment variable containing a private-key encryption password.")
    keygen.add_argument("--force", action="store_true", help="Replace existing key files.")

    issue = lic_sub.add_parser("issue", help="Issue a signed customer license.")
    issue.add_argument("--private-key", type=Path, required=True)
    issue.add_argument("--output", "-o", type=Path, default=Path("SATANOBF.license"))
    issue.add_argument("--product", required=True)
    issue.add_argument("--machine-id", help="Bind the license to a value from license machine-id; omit for floating licenses.")
    issue.add_argument("--expires", help="Expiry as YYYY-MM-DD or an ISO-8601 timestamp; omit for no expiry.")
    issue.add_argument("--subject", help="Customer or licensee label.")
    issue.add_argument("--feature", action="append", default=[], help="Feature entitlement (repeatable).")
    issue.add_argument("--password-env", help="Environment variable containing a private-key encryption password.")

    verify = lic_sub.add_parser("verify", help="Verify a license on this machine.")
    verify.add_argument("--public-key", type=Path, required=True)
    verify.add_argument("--license-file", type=Path, default=Path("SATANOBF.license"))
    verify.add_argument("--product", help="Require a specific product identifier.")

    subs.add_parser("info", help="Show version and available transformations.")
    return parser


def _selected_options(args: argparse.Namespace) -> ObfuscationOptions:
    strings, numbers, rounds, builtins = LEVELS[args.level]
    if args.rename_builtins:
        builtins = True
    if args.no_rename_builtins:
        builtins = False
    return ObfuscationOptions(
        rename_locals=not args.no_rename_locals,
        encode_strings=(strings or args.strings) and args.runtime != "vm2",
        encode_numbers=(numbers or args.numbers) and args.runtime != "vm2",
        encode_bytes=args.encode_bytes and args.runtime != "vm2",
        encode_floats=args.encode_floats and args.runtime != "vm2",
        control_flow=args.control_flow,
        encoding_rounds=rounds,
        use_runtime=args.runtime not in {"none", "vm", "vm2"},
        rename_builtins=builtins and args.runtime != "vm2",
        rename_private=args.rename_private,
        license_public_key=load_public_key(args.license_public_key) if args.license_public_key else None,
        license_file_name=args.license_file_name,
        license_product=args.license_product,
    )


def _copy_runtime_helper(output_dir: Path) -> Path:
    source = Path(__file__).with_name("runtime.py")
    destination = output_dir / "satanobf_runtime.py"
    output_dir.mkdir(parents=True, exist_ok=True)
    runtime_code = source.read_text(encoding="utf-8")
    protected = obfuscate_source(
        runtime_code,
        options=ObfuscationOptions(
            rename_locals=True,
            encode_strings=True,
            encode_numbers=True,
            encoding_rounds=3,
            use_runtime=False,
            rename_builtins=False,
        ),
        filename=str(source),
    )
    destination.write_text(protected.code, encoding="utf-8")
    return destination


def _compile_pyc(source_file: Path) -> Path:
    cache = source_file.parent / "__pycache__"
    cache.mkdir(parents=True, exist_ok=True)
    target = cache / f"{source_file.stem}.{sys.implementation.cache_tag}.pyc"
    py_compile.compile(str(source_file), cfile=str(target), doraise=True)
    return target


def _check(input_path: Path, *, runtime: str = "python") -> int:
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

    failures = 0
    for file in files:
        try:
            with tokenize.open(str(file)) as stream:
                source = stream.read()
            if runtime == "vm2":
                compile_vm2_source(source)
            else:
                compile(source, str(file), "exec")
        except (OSError, UnicodeError, SyntaxError, LookupError, VM2CompileError) as exc:
            print(f"ERROR [{file}]: {exc}", file=sys.stderr)
            failures += 1

    if failures:
        print(f"Found {failures} incompatible file(s) out of {len(files)}.", file=sys.stderr)
        return 1
    print(f"Validated {len(files)} Python file(s) for runtime '{runtime}'.")
    return 0



def _verify_outputs(python_paths: Sequence[Path], required_artifacts: Sequence[Path]) -> None:
    checked_paths = set()
    checked = 0
    for path in python_paths:
        resolved = path.resolve()
        if resolved in checked_paths:
            continue
        checked_paths.add(resolved)
        if not path.is_file():
            raise SatanObfError(f"Generated Python file is missing: {path}")
        with tokenize.open(str(path)) as stream:
            compile(stream.read(), str(path), "exec")
        checked += 1
    for path in required_artifacts:
        if not path.is_file() or path.stat().st_size == 0:
            raise SatanObfError(f"Generated runtime artifact is missing or empty: {path}")
    print(
        f"Verification passed: {checked} Python file(s) and "
        f"{len(required_artifacts)} native artifact(s)."
    )


def _write_build_report(
    report_path: Path,
    *,
    args: argparse.Namespace,
    selected: ObfuscationOptions,
    results: dict,
    generated_paths: dict,
    runtime_artifacts: Sequence[Path],
    verification: str,
) -> None:
    entries = []
    for name, result in sorted(results.items()):
        source_path = args.input if args.input.is_file() else args.input / Path(name)
        output_path = generated_paths.get(name)
        entries.append({
            "path": name,
            "source_bytes": source_path.stat().st_size if source_path.is_file() else None,
            "output_path": str(output_path) if output_path else None,
            "output_bytes": output_path.stat().st_size if output_path and output_path.is_file() else None,
            "mapped_scopes": len(result.mapping),
            "renamed_items": sum(len(values) for values in result.mapping.values()),
            "warnings": list(result.warnings),
        })
    payload = {
        "tool": "SATANOBF",
        "version": __version__,
        "runtime": args.runtime,
        "level": args.level,
        "options": {
            "rename_locals": selected.rename_locals,
            "rename_private": selected.rename_private,
            "rename_builtins": selected.rename_builtins,
            "encode_strings": selected.encode_strings,
            "encode_numbers": selected.encode_numbers,
            "encode_bytes": selected.encode_bytes,
            "encode_floats": selected.encode_floats,
            "control_flow": selected.control_flow,
            "xor": args.xor,
            "pack": args.pack,
            "compile_cython": args.compile_cython,
            "copy_data": args.copy_data,
        },
        "verification": verification,
        "runtime_artifacts": [str(path) for path in runtime_artifacts],
        "summary": {
            "files": len(entries),
            "warnings": sum(len(entry["warnings"]) for entry in entries),
            "mapped_scopes": sum(entry["mapped_scopes"] for entry in entries),
            "renamed_items": sum(entry["renamed_items"] for entry in entries),
        },
        "files": entries,
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"Build report: {report_path}")


def _runtime_signature(args: argparse.Namespace, runtime_sha256: str):
    key_path = args.runtime_signing_key
    if key_path is None:
        return None, None
    password = None
    password_name = args.runtime_signing_password_env
    if password_name:
        password = os.environ.get(password_name)
        if password is None:
            raise SatanObfError(
                f"Runtime signing password environment variable is not set: {password_name}"
            )
    try:
        return sign_runtime_hash(runtime_sha256, key_path, password=password)
    except ValueError as exc:
        raise SatanObfError(str(exc)) from exc

def _project_output_path(input_root: Path, output_root: Path, relative: str) -> Path:
    path = Path(relative)
    if (input_root / "__init__.py").is_file():
        path = Path(input_root.name) / path
    return output_root / path



def _run_rust(args: argparse.Namespace) -> int:
    if not args.input.is_file() or args.input.suffix.lower() != ".py":
        raise SatanObfError("--to-rust currently accepts one .py file, not a project directory.")
    incompatible = (
        args.runtime != "python" or args.xor or args.pyc or args.compile_cython
        or args.themida_exe or args.themida_project or args.license_public_key
        or args.runtime_signing_key or args.runtime_signing_password_env or args.encryption_password_env or args.copy_data
    )
    if incompatible:
        raise SatanObfError("--to-rust is a separate backend; remove VM, Cython, license, Themida, .pyc, and project-only options.")
    if args.output.suffix.lower() == ".exe" and os.name != "nt":
        raise SatanObfError("A Windows .exe must be built on Windows; rustc normally targets the host OS.")
    try:
        with tokenize.open(str(args.input)) as stream:
            source = stream.read()
        rust_source = transpile_python_to_rust(source, str(args.input))
    except RustTranspileError as exc:
        raise SatanObfError(str(exc)) from exc

    requested = args.output
    if requested.suffix.lower() == ".exe":
        rust_path, executable, output_dir = requested.with_suffix(".rs"), requested, requested.parent
    elif requested.suffix.lower() == ".rs":
        rust_path, output_dir = requested, requested.parent
        executable = requested.with_suffix(".exe" if os.name == "nt" else "")
    else:
        output_dir = requested
        rust_path = output_dir / f"{args.input.stem}.rs"
        executable = output_dir / f"{args.input.stem}{'.exe' if os.name == 'nt' else ''}"

    output_dir.mkdir(parents=True, exist_ok=True)
    rust_path.write_text(rust_source, encoding="utf-8")
    print(f"Generated Rust source: {rust_path}")

    compiled = False
    if args.compile:
        compiler = args.rustc or os.environ.get("RUSTC") or shutil.which("rustc")
        if not compiler:
            raise SatanObfError("rustc was not found. Install the stable Rust toolchain, then reopen the terminal.")
        if isinstance(compiler, Path):
            if compiler.exists():
                compiler = str(compiler.resolve())
            else:
                compiler = str(compiler)
        temp_executable = executable.with_name(
            f".{executable.stem}.satanobf-tmp{executable.suffix}"
        )
        temp_executable.unlink(missing_ok=True)
        try:
            process = subprocess.run(
                [str(compiler), "--edition=2021", "-C", f"opt-level={args.rust_optimize}",
                 str(rust_path.resolve()), "-o", str(temp_executable.resolve())],
                cwd=str(output_dir.resolve()), capture_output=True, text=True, check=False,
            )
            if process.returncode:
                if process.stdout: print(process.stdout, file=sys.stderr)
                if process.stderr: print(process.stderr, file=sys.stderr)
                raise SatanObfError(f"rustc failed with exit code {process.returncode}.")
            if not temp_executable.is_file() or temp_executable.stat().st_size == 0:
                raise SatanObfError("rustc reported success but the executable is missing or empty.")
            if os.name == "nt" and temp_executable.read_bytes()[:2] != b"MZ":
                raise SatanObfError("The generated file is not a valid Windows PE executable.")
            temp_executable.replace(executable)
        finally:
            temp_executable.unlink(missing_ok=True)
        compiled = True
        print(f"Compiled native executable: {executable}")
    if args.verify:
        if not rust_path.is_file() or rust_path.stat().st_size == 0:
            raise SatanObfError("Rust source verification failed.")
        if compiled and (not executable.is_file() or executable.stat().st_size == 0):
            raise SatanObfError("Executable verification failed.")
        print("Rust build verification passed.")

    if args.report is not None:
        report = {
            "tool": "SATANOBF", "version": __version__, "backend": "rust",
            "input": str(args.input), "rust_source": str(rust_path),
            "executable": str(executable) if compiled else None,
            "compiled": compiled, "rust_optimize": args.rust_optimize if compiled else None,
        }
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Build report: {args.report}")
    if compiled and os.name != "nt":
        print("Note: this is a native executable for the current host OS, not a Windows .exe.")
    print(f"SATANOBF {__version__} Rust backend finished.")
    return 0


def _run_obfuscate(args: argparse.Namespace) -> int:
    if args.to_rust:
        return _run_rust(args)
    if args.compile:
        raise SatanObfError("--compile requires --to-rust.")
    if not args.input.exists():
        raise SatanObfError(f"Input does not exist: {args.input}")
    selected = _selected_options(args)
    vm_runtime_file: Optional[Path] = None
    vm2_runtime_file: Optional[Path] = None
    generated_paths: dict[str, Path] = {}
    runtime_artifacts: list[Path] = []
    if args.xor and args.runtime != "vm":
        raise SatanObfError("--xor requires --runtime vm.")
    encryption_password: Optional[bytes] = None
    if args.encryption_password_env:
        if args.runtime not in {"vm", "vm2"}:
            raise SatanObfError("--encryption-password-env requires --runtime vm or vm2.")
        if args.xor:
            raise SatanObfError("--encryption-password-env cannot be combined with --xor.")
        if not args.encryption_password_env.isidentifier():
            raise SatanObfError("--encryption-password-env must be a valid environment variable name.")
        secret_value = os.environ.get(args.encryption_password_env)
        if not secret_value:
            raise SatanObfError(
                f"Encryption password environment variable is missing or empty: {args.encryption_password_env}"
            )
        encryption_password = secret_value.encode("utf-8")
    if args.runtime_signing_key and args.runtime not in {"vm", "vm2"}:
        raise SatanObfError("--runtime-signing-key requires --runtime vm or vm2.")
    if args.runtime_signing_password_env and not args.runtime_signing_key:
        raise SatanObfError("--runtime-signing-password-env requires --runtime-signing-key.")
    if bool(args.themida_exe) != bool(args.themida_project):
        raise SatanObfError("--themida-exe and --themida-project must be supplied together.")
    if (args.themida_exe or args.themida_project) and not args.compile_cython:
        raise SatanObfError("Themida integration requires --compile-cython so SATANOBF has a native .pyd to protect.")
    if args.compile_cython and args.runtime in {"vm", "vm2"}:
        raise SatanObfError("--compile-cython and --runtime vm/vm2 are separate native backends; choose one.")
    if args.runtime == "vm2" and args.license_public_key:
        raise SatanObfError("SVM2 does not support embedded license guards yet; use --runtime vm or python.")
    if args.runtime == "vm2" and args.pack != "zlib":
        raise SatanObfError("SVM2 currently requires zlib packing; --pack none is not supported.")
    if args.input.is_dir() and args.compile_cython:
        raise SatanObfError("--compile-cython currently compiles one .py module per invocation.")
    if args.input.is_file():
        if args.output.exists() and args.output.is_dir():
            destination = args.output / args.input.name
        elif args.output.suffix.lower() == ".py":
            destination = args.output
        else:
            destination = args.output / args.input.name
        output_root = destination.parent
        if args.runtime == "vm":
            with tokenize.open(str(args.input)) as stream:
                source_text = stream.read()
            result = obfuscate_source(source_text, options=selected, filename=str(args.input))
            payload = create_vm_payload(
                result.code,
                str(args.input),
                compressed=args.pack == "zlib",
                xor_enabled=args.xor,
                encryption_password=encryption_password,
            )
            destination.parent.mkdir(parents=True, exist_ok=True)
            vm_runtime_file = build_vm_runtime(output_root)
            runtime_artifacts.append(vm_runtime_file)
            runtime_sha256 = hashlib.sha256(vm_runtime_file.read_bytes()).hexdigest()
            runtime_public_key, runtime_signature = _runtime_signature(args, runtime_sha256)
            destination.write_text(
                render_vm_loader(
                    payload, vm_runtime_file.name, runtime_sha256,
                    runtime_public_key=runtime_public_key,
                    runtime_signature=runtime_signature,
                    encryption_password_env=args.encryption_password_env,
                ),
                encoding="utf-8",
            )
            print(f"Created VM bootstrap: {destination}")
            generated_paths[args.input.name] = destination
        elif args.runtime == "vm2":
            with tokenize.open(str(args.input)) as stream:
                source_text = stream.read()
            result = obfuscate_source(source_text, options=selected, filename=str(args.input))
            payload = create_vm2_payload(result.code)
            destination.parent.mkdir(parents=True, exist_ok=True)
            vm2_runtime_file = build_vm2_runtime(output_root)
            runtime_artifacts.append(vm2_runtime_file)
            runtime_sha256 = hashlib.sha256(vm2_runtime_file.read_bytes()).hexdigest()
            runtime_public_key, runtime_signature = _runtime_signature(args, runtime_sha256)
            destination.write_text(
                render_vm2_loader(
                    payload, vm2_runtime_file.name, runtime_sha256,
                    runtime_public_key=runtime_public_key,
                    runtime_signature=runtime_signature,
                    encryption_password=encryption_password,
                    encryption_password_env=args.encryption_password_env,
                ),
                encoding="utf-8",
            )
            print(f"Created SVM2 loader: {destination}")
            generated_paths[args.input.name] = destination
        elif args.compile_cython:
            with tokenize.open(str(args.input)) as stream:
                source_text = stream.read()
            result = obfuscate_source(source_text, options=selected, filename=str(args.input))
            module_name, binary_file = build_cython_module(
                result.code, output_root, optimization=args.cython_optimize
            )
            if args.themida_exe and args.themida_project:
                binary_file = protect_with_themida(
                    binary_file, args.themida_exe, args.themida_project
                )
                print(f"Themida-protected native module: {binary_file}")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(
                render_cython_loader(module_name, binary_file), encoding="utf-8"
            )
            print(f"Created Cython loader: {destination}")
            generated_paths[args.input.name] = destination
            print(f"Compiled native module: {binary_file}")
            runtime_artifacts.append(binary_file)
        else:
            result = obfuscate_file(args.input, destination, options=selected)
            print(f"Created: {destination}")
        results = {args.input.name: result}
        generated_paths.setdefault(args.input.name, destination)
        if args.pyc:
            print(f"Compiled: {_compile_pyc(destination)}")
    elif args.input.is_dir():
        output_root = args.output
        if args.runtime == "vm":
            project_root = args.input.resolve()
            resolved_output = output_root.resolve()
            if resolved_output == project_root or resolved_output.is_relative_to(project_root):
                raise SatanObfError(
                    "For VM project output, choose a directory outside the input project."
                )
            with tempfile.TemporaryDirectory(prefix="satanobf-project-") as stage_name:
                results = obfuscate_project(
                    args.input, Path(stage_name), options=selected
                )
            vm_runtime_file = build_vm_runtime(output_root)
            runtime_artifacts.append(vm_runtime_file)
            runtime_sha256 = hashlib.sha256(vm_runtime_file.read_bytes()).hexdigest()
            runtime_public_key, runtime_signature = _runtime_signature(args, runtime_sha256)
            for relative, result in sorted(results.items()):
                destination = _project_output_path(args.input, output_root, relative)
                destination.parent.mkdir(parents=True, exist_ok=True)
                runtime_relative = os.path.relpath(
                    vm_runtime_file, destination.parent
                ).replace(os.sep, "/")
                payload = create_vm_payload(
                    result.code,
                    relative,
                    compressed=args.pack == "zlib",
                    xor_enabled=args.xor,
                    encryption_password=encryption_password,
                )
                loader = render_vm_loader(
                    payload, runtime_relative, runtime_sha256,
                    runtime_public_key=runtime_public_key,
                    runtime_signature=runtime_signature,
                    encryption_password_env=args.encryption_password_env,
                )
                destination.write_text(loader, encoding="utf-8")
                generated_paths[relative] = destination
                print(f"Created encrypted loader: {destination}")
                if args.pyc:
                    print(f"Compiled: {_compile_pyc(destination)}")
            print(f"Created {len(results)} encrypted Python file(s) using one native runtime in: {output_root}")
        elif args.runtime == "vm2":
            project_root = args.input.resolve()
            resolved_output = output_root.resolve()
            if resolved_output == project_root or resolved_output.is_relative_to(project_root):
                raise SatanObfError(
                    "For SVM2 project output, choose a directory outside the input project."
                )
            with tempfile.TemporaryDirectory(prefix="satanobf-vm2-project-") as stage_name:
                results = obfuscate_project(
                    args.input, Path(stage_name), options=selected
                )
            vm2_runtime_file = build_vm2_runtime(output_root)
            runtime_artifacts.append(vm2_runtime_file)
            runtime_sha256 = hashlib.sha256(vm2_runtime_file.read_bytes()).hexdigest()
            runtime_public_key, runtime_signature = _runtime_signature(args, runtime_sha256)
            for relative, result in sorted(results.items()):
                destination = _project_output_path(args.input, output_root, relative)
                destination.parent.mkdir(parents=True, exist_ok=True)
                runtime_relative = os.path.relpath(
                    vm2_runtime_file, destination.parent
                ).replace(os.sep, "/")
                payload = create_vm2_payload(result.code)
                loader = render_vm2_loader(
                    payload, runtime_relative, runtime_sha256,
                    runtime_public_key=runtime_public_key,
                    runtime_signature=runtime_signature,
                    encryption_password=encryption_password,
                    encryption_password_env=args.encryption_password_env,
                )
                destination.write_text(loader, encoding="utf-8")
                generated_paths[relative] = destination
                print(f"Created SVM2 loader: {destination}")
                if args.pyc:
                    print(f"Compiled: {_compile_pyc(destination)}")
            print(f"Created {len(results)} SVM2 Python file(s) using one native runtime in: {output_root}")
        else:
            results = obfuscate_project(args.input, output_root, options=selected)
            generated_paths.update({relative: _project_output_path(args.input, output_root, relative) for relative in results})
            print(f"Created {len(results)} Python file(s) in: {output_root}")
            if args.pyc:
                for relative in sorted(results):
                    print(f"Compiled: {_compile_pyc(output_root / relative)}")
        if args.copy_data:
            print(f"Copied {copy_project_data(args.input, output_root)} non-Python data file(s).")
    else:
        raise SatanObfError(f"Unsupported input: {args.input}")

    if args.runtime == "vm":
        if vm_runtime_file is None:
            raise RuntimeError("VM runtime was not built.")
        print(f"Native VM runtime: {vm_runtime_file}")
        if args.xor:
            print("Payload: BLAKE2s-derived XOR masking with an integrity tag; this is obfuscation, not strong encryption.")
        else:
            print("Payload: AES-256-GCM authenticated encryption; decryption key is embedded in an obfuscated form.")
        print("Loader: custom Base512 representation, XOR-masked strings and short generated identifiers.")
        print("Runtime verification is embedded in the loader; no checksum sidecar is generated.")
    elif args.runtime == "vm2":
        if vm2_runtime_file is None:
            raise RuntimeError("SVM2 native runtime was not built.")
        print(f"Native SVM2 runtime: {vm2_runtime_file}")
        print("Payload: custom SVM2 instructions compressed with zlib, encrypted with AES-256-GCM, and represented with Base512 in the .py loader.")
        print("SVM2 runs its own native instruction loop; it does not load marshal code objects or call PyEval_EvalCode.")
        print("Compatibility: supported Python subset only; unsupported syntax is rejected during compilation.")
    elif args.runtime == "native" or (args.runtime == "python" and (selected.encode_strings or selected.encode_numbers or selected.encode_bytes or selected.encode_floats)):
        runtime_file = _copy_runtime_helper(output_root)
        print(f"Runtime: {runtime_file}")
        if args.runtime == "native":
            native_file = build_native_runtime(output_root)
            runtime_artifacts.append(native_file)
            print(f"Native runtime: {native_file}")

    for filename, result in sorted(results.items()):
        for warning in result.warnings:
            print(f"WARNING [{filename}]: {warning}", file=sys.stderr)
    if args.map_file:
        write_mapping(args.map_file, results)
        print(f"Private mapping written: {args.map_file}")
    verification = "not_requested"
    if args.verify:
        verification_paths = list(generated_paths.values())
        needs_helper = args.runtime == "native" or (
            args.runtime == "python" and (selected.encode_strings or selected.encode_numbers or selected.encode_bytes or selected.encode_floats)
        )
        if needs_helper:
            verification_paths.append(output_root / "satanobf_runtime.py")
        _verify_outputs(verification_paths, runtime_artifacts)
        verification = "passed"
    if args.report is not None:
        _write_build_report(
            args.report, args=args, selected=selected, results=results,
            generated_paths=generated_paths, runtime_artifacts=runtime_artifacts,
            verification=verification,
        )
    total = sum(len(result.mapping) for result in results.values())
    print(f"SATANOBF {__version__} finished | level={args.level} | mapped scopes={total}")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "obfuscate":
            return _run_obfuscate(args)
        if args.command in {"obfuscate-all", "all"}:
            args.input = args.directory
            if args.output is None:
                source_root = args.input.resolve()
                args.output = source_root.parent / f"{source_root.name}_satanobf"
            return _run_obfuscate(args)
        if args.command == "build-runtime":
            if args.kind in {"native", "both", "all"}:
                _copy_runtime_helper(args.output)
                path = build_native_runtime(args.output)
                print(f"Built native decoder: {path}")
            if args.kind in {"vm", "both", "all"}:
                vm_path = build_vm_runtime(args.output)
                print(f"Built native CPython-VM launcher: {vm_path}")
            if args.kind in {"vm2", "all"}:
                vm2_path = build_vm2_runtime(args.output)
                print(f"Built native SVM2 interpreter: {vm2_path}")
            return 0
        if args.command == "license":
            password_name = getattr(args, "password_env", None)
            password = None
            if password_name:
                password = os.environ.get(password_name)
                if password is None:
                    raise SatanObfError(f"Password environment variable is not set: {password_name}")
            if args.license_command == "machine-id":
                print(get_machine_id())
                return 0
            if args.license_command == "keygen":
                private_path, public_path = generate_keypair(
                    args.private_key, args.public_key, password=password, force=args.force
                )
                print(f"Private signing key: {private_path}")
                print(f"Public verification key: {public_path}")
                if password is None:
                    print("WARNING: private key is unencrypted; store it offline and never commit or distribute it.")
                return 0
            if args.license_command == "issue":
                license_path = issue_license(
                    args.private_key, args.output, product=args.product,
                    machine_id=args.machine_id, expires=args.expires, subject=args.subject,
                    features=args.feature, password=password,
                )
                print(f"Signed license created: {license_path}")
                print("Deliver this license file separately to the customer.")
                return 0
            if args.license_command == "verify":
                payload = verify_license(
                    args.license_file, args.public_key, product=args.product
                )
                print(f"License valid: {payload['license_id']}")
                print(f"Product: {payload['product']}")
                print(f"Expires: {payload['expires_at'] or 'never'}")
                print(f"Machine-bound: {'yes' if payload['machine_id'] else 'no'}")
                return 0
        if args.command == "check":
            return _check(args.input, runtime=args.runtime)
        if args.command == "info":
            print(f"SATANOBF {__version__}")
            print("Levels: 1=rename locals, 2=+BLAKE2s-derived XOR strings, 3=+XOR integers, 4=+2 seed-derivation rounds and aliases, 5=+3 rounds.")
            print("VM mode: AES-256-GCM by default; --xor selects the legacy BLAKE2s-derived XOR format. This mode executes marshalled CPython code objects.")
            print("VM2 mode: custom SVM2 bytecode interpreted by a separate native C instruction loop; does not execute marshal/PyCode objects.")
            print("Runtime choices: python/native literal decoder, vm legacy CPython launcher, or vm2 native SVM2 interpreter.")
            print("Built-in aliasing is conservative and skips names shadowed anywhere in the module.")
            print("Private renaming: --rename-private renames underscore-prefixed definitions and supported internal call sites; public names stay stable.")
            print("Cython mode: --compile-cython builds a native extension for one transformed .py module.")
            print("Licensing: satanobf license keygen|issue|verify|machine-id uses offline Ed25519 signatures.")
            print("Themida: optional external post-protection for a compiled Windows .pyd.")
            return 0
    except (SatanObfError, OSError, RuntimeError, ValueError, py_compile.PyCompileError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
