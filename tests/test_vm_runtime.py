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
