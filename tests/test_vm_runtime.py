from __future__ import annotations

import importlib
import sys
from pathlib import Path

import pytest

from satanobf.native import build_vm_runtime
from satanobf.vm import create_vm_payload, render_vm_loader


def _load_native_vm(tmp_path: Path, monkeypatch):
    extension = build_vm_runtime(tmp_path)
    assert extension.is_file()
    monkeypatch.syspath_prepend(str(tmp_path))
    importlib.invalidate_caches()
    sys.modules.pop("_satanobf_vm", None)
    return importlib.import_module("_satanobf_vm")


def test_vm_loader_keeps_python_extension_and_executes_program(tmp_path: Path, monkeypatch):
    vm = _load_native_vm(tmp_path, monkeypatch)
    source = "answer = 40 + 2\nmessage = 'vm runtime works'\n"
    payload = create_vm_payload(
        source,
        "sample.py",
        xor_enabled=True,
        compressed=True,
        anti_tamper=True,
    )
    loader = render_vm_loader(payload)
    assert "import _satanobf_vm" in loader
    assert "bytes((" in loader
    assert "base64" not in loader.lower()

    namespace = {"__name__": "__main__", "__file__": str(tmp_path / "sample.py")}
    exec(loader, namespace)
    assert namespace["answer"] == 42
    assert namespace["message"] == "vm runtime works"
    assert not list(tmp_path.glob("*.exe"))
    assert not list(tmp_path.glob("*.pyc"))


def test_vm_integrity_check_rejects_modified_digest(tmp_path: Path, monkeypatch):
    vm = _load_native_vm(tmp_path, monkeypatch)
    payload = create_vm_payload(
        "answer = 42\n",
        "sample.py",
        xor_enabled=True,
        compressed=True,
        anti_tamper=True,
    )
    wrong_digest = bytes([payload.digest[0] ^ 1]) + payload.digest[1:]
    with pytest.raises(RuntimeError, match="anti-tamper"):
        vm.run(
            payload.data,
            payload.seed,
            wrong_digest,
            {},
            payload.compressed,
            payload.xor_enabled,
        )


def test_vm_payload_supports_plain_bytes_without_xor_or_compression():
    payload = create_vm_payload(
        "value = 7\n",
        "sample.py",
        xor_enabled=False,
        compressed=False,
        anti_tamper=False,
    )
    assert payload.seed == b""
    assert payload.digest == b""
    assert payload.compressed is False
    assert payload.xor_enabled is False


def test_cli_vm_mode_outputs_py_loader_and_native_runtime(tmp_path: Path, monkeypatch):
    import runpy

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
    assert loader.is_file()
    assert list(output.glob("_satanobf_vm*.pyd")) or list(output.glob("_satanobf_vm*.so"))
    assert not list(output.glob("*.exe"))
    assert not list(output.glob("*.pyd")) or all(
        path.name.startswith("_satanobf_vm") for path in output.glob("*.pyd")
    )

    monkeypatch.syspath_prepend(str(output))
    namespace = runpy.run_path(str(loader))
    assert namespace["ANSWER"] == 42
    assert namespace["MESSAGE"] == "protected by VM"
