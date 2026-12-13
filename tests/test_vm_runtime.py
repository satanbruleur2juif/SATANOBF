from __future__ import annotations

import hashlib
import importlib.util
import sys
from pathlib import Path

import pytest

from satanobf.native import _checksum_matches, build_vm_runtime
from satanobf.vm import MAGIC, create_vm_payload, render_vm_loader


def _load_native_vm(tmp_path: Path):
    extension = build_vm_runtime(tmp_path)
    assert extension.is_file()
    spec = importlib.util.spec_from_file_location("_satanobf_vm", str(extension))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["_satanobf_vm"] = module
    spec.loader.exec_module(module)
    return module, extension


def _run_loader(tmp_path: Path, payload_source: str):
    payload = create_vm_payload(
        payload_source,
        "private/local/path/sample.py",
        xor_enabled=True,
        compressed=True,
        anti_tamper=True,
    )
    extension = build_vm_runtime(tmp_path)
    loader = render_vm_loader(
        payload,
        extension.name,
        hashlib.sha256(extension.read_bytes()).hexdigest(),
    )
    script = tmp_path / "sample.py"
    script.write_text(loader, encoding="utf-8")
    namespace = {"__name__": "__main__", "__file__": str(script)}
    exec(compile(loader, str(script), "exec"), namespace)
    return namespace, script, extension


def test_pyarmor_style_bootstrap_uses_one_native_entrypoint(tmp_path: Path):
    namespace, script, extension = _run_loader(
        tmp_path,
        "def answer():\n    return 40 + 2\nMESSAGE = 'native payload works'\n",
    )
    assert namespace["answer"]() == 42
    assert namespace["MESSAGE"] == "native payload works"
    loader = script.read_text(encoding="utf-8")
    assert ".__satanobf__(__name__, __file__," in loader
    assert "base64" not in loader.lower()
    assert _checksum_matches(extension)
    assert Path(str(extension) + ".sha256").is_file()
    assert namespace["answer"].__code__.co_filename == "<satanobf>"


def test_payload_integrity_rejects_modified_binary_blob(tmp_path: Path):
    vm, _extension = _load_native_vm(tmp_path)
    payload = create_vm_payload("VALUE = 42\n", "sample.py")
    changed = bytearray(payload.blob)
    changed[-1] ^= 0x01
    with pytest.raises(RuntimeError, match="integrity"):
        vm.__satanobf__("__main__", "sample.py", bytes(changed), {})


def test_runtime_file_is_checked_before_native_import(tmp_path: Path):
    payload = create_vm_payload("VALUE = 7\n", "sample.py")
    extension = build_vm_runtime(tmp_path)
    loader = render_vm_loader(
        payload,
        extension.name,
        hashlib.sha256(extension.read_bytes()).hexdigest(),
    )
    script = tmp_path / "tampered.py"
    script.write_text(loader, encoding="utf-8")
    original = extension.read_bytes()
    extension.write_bytes(original[:-1] + bytes((original[-1] ^ 0x01,)))
    with pytest.raises(ImportError, match="runtime integrity"):
        exec(compile(loader, str(script), "exec"), {
            "__name__": "__main__",
            "__file__": str(script),
        })


def test_vm_payload_supports_plain_bytes_without_xor_or_integrity(tmp_path: Path):
    vm, _extension = _load_native_vm(tmp_path)
    payload = create_vm_payload(
        "value = 7\n",
        "sample.py",
        xor_enabled=False,
        compressed=False,
        anti_tamper=False,
    )
    assert payload.blob.startswith(MAGIC)
    assert len(payload.seed) == 32
    assert len(payload.nonce) == 16
    assert vm.__satanobf__("__main__", "sample.py", payload.blob, {}) is None


def test_vm_cli_outputs_verified_native_bootstrap(tmp_path: Path, monkeypatch):
    from satanobf.cli import main

    source = tmp_path / "source.py"
    output = tmp_path / "dist"
    source.write_text(
        "MESSAGE = 'protected by VM'\nANSWER = 20 + 22\n",
        encoding="utf-8",
    )
    assert main([
        "obfuscate",
        str(source),
        "--level",
        "5",
        "--runtime",
        "vm",
        "--xor",
        "--pack",
        "zlib",
        "--anti-tamper",
        "-o",
        str(output),
    ]) == 0

    loader = output / "source.py"
    runtime_files = list(output.glob("_satanobf_vm*.pyd")) or list(output.glob("_satanobf_vm*.so"))
    assert loader.is_file()
    assert len(runtime_files) == 1
    assert Path(str(runtime_files[0]) + ".sha256").is_file()
    assert ".__satanobf__(__name__, __file__," in loader.read_text(encoding="utf-8")

    monkeypatch.syspath_prepend(str(output))
    namespace = {"__name__": "__main__", "__file__": str(loader)}
    exec(compile(loader.read_text(encoding="utf-8"), str(loader), "exec"), namespace)
    assert namespace["ANSWER"] == 42
    assert namespace["MESSAGE"] == "protected by VM"


def test_invalid_runtime_checksum_is_not_trusted(tmp_path: Path):
    extension = build_vm_runtime(tmp_path)
    sidecar = Path(str(extension) + ".sha256")
    sidecar.write_text("0" * 64 + "  " + extension.name + "\n", encoding="ascii")
    assert not _checksum_matches(extension)
