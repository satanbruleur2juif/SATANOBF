from __future__ import annotations

import hashlib
import importlib.util
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from satanobf.native import build_vm_runtime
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


def _run_loader(tmp_path: Path, payload_source: str, *, compressed: bool = True):
    payload = create_vm_payload(
        payload_source,
        "private/local/path/sample.py",
        compressed=compressed,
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
    return namespace, script, extension, payload


def test_vm_loader_runs_aes_gcm_encrypted_payload(tmp_path: Path):
    namespace, script, extension, payload = _run_loader(
        tmp_path,
        "def answer():\n    return 40 + 2\nMESSAGE = 'native payload works'\n",
    )
    assert namespace["answer"]() == 42
    assert namespace["MESSAGE"] == "native payload works"
    loader = script.read_text(encoding="utf-8")
    assert "AESGCM" not in loader
    assert "public_key" not in loader.lower()
    assert "key =" not in loader.lower()
    assert "#" not in loader
    assert b"native payload works" not in payload.data
    assert not Path(str(extension) + ".sha256").exists()
    assert namespace["answer"].__code__.co_filename == "<satanobf>"


def test_modified_encrypted_payload_is_rejected(tmp_path: Path):
    payload = create_vm_payload("VALUE = 42\n", "sample.py")
    changed = bytearray(payload.data)
    changed[-1] ^= 0x01
    altered = replace(
        payload,
        data=bytes(changed),
        blob=payload.aad + payload.nonce + bytes(changed),
    )
    extension = build_vm_runtime(tmp_path)
    loader = render_vm_loader(
        altered,
        extension.name,
        hashlib.sha256(extension.read_bytes()).hexdigest(),
    )
    script = tmp_path / "tampered.py"
    script.write_text(loader, encoding="utf-8")
    with pytest.raises(Exception):
        exec(compile(loader, str(script), "exec"), {
            "__name__": "__main__",
            "__file__": str(script),
        })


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
    with pytest.raises(ImportError, match="Protected runtime verification failed"):
        exec(compile(loader, str(script), "exec"), {
            "__name__": "__main__",
            "__file__": str(script),
        })


def test_vm_payload_is_encrypted_when_compression_is_disabled(tmp_path: Path):
    payload = create_vm_payload(
        "VALUE = 'not visible in ciphertext'\n",
        "sample.py",
        compressed=False,
    )
    assert payload.blob.startswith(MAGIC)
    assert len(payload.key) == 32
    assert len(payload.nonce) == 12
    assert b"not visible in ciphertext" not in payload.data

    namespace, _script, _extension, _payload = _run_loader(
        tmp_path,
        "VALUE = 'not visible in ciphertext'\n",
        compressed=False,
    )
    assert namespace["VALUE"] == "not visible in ciphertext"


def test_vm_cli_outputs_encrypted_native_bootstrap(tmp_path: Path, monkeypatch):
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
        "--pack",
        "zlib",
        "-o",
        str(output),
    ]) == 0

    loader = output / "source.py"
    runtime_files = list(output.glob("_satanobf_vm*.pyd")) or list(output.glob("_satanobf_vm*.so"))
    assert loader.is_file()
    assert len(runtime_files) == 1
    assert not Path(str(runtime_files[0]) + ".sha256").exists()
    loader_text = loader.read_text(encoding="utf-8")
    assert "AESGCM" not in loader_text
    assert "public_key" not in loader_text.lower()
    assert "#" not in loader_text

    monkeypatch.syspath_prepend(str(output))
    namespace = {"__name__": "__main__", "__file__": str(loader)}
    exec(compile(loader_text, str(loader), "exec"), namespace)
    assert namespace["ANSWER"] == 42
    assert namespace["MESSAGE"] == "protected by VM"


def test_vm_runtime_is_reused_without_checksum_sidecar(tmp_path: Path):
    first = build_vm_runtime(tmp_path)
    second = build_vm_runtime(tmp_path)
    assert first == second
    assert first.is_file()
    assert not Path(str(first) + ".sha256").exists()


def test_vm_project_uses_one_shared_runtime_for_all_python_files(tmp_path: Path, monkeypatch):
    from satanobf.cli import main
    import runpy

    project = tmp_path / "project"
    package = project / "pkg"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "worker.py").write_text(
        "def answer():\n    return 40 + 2\n", encoding="utf-8"
    )
    (project / "main.py").write_text(
        "from pkg.worker import answer\nRESULT = answer()\n", encoding="utf-8"
    )

    output = tmp_path / "dist"
    assert main([
        "obfuscate",
        str(project),
        "--level",
        "5",
        "--runtime",
        "vm",
        "--pack",
        "zlib",
        "-o",
        str(output),
    ]) == 0

    runtime_files = list(output.glob("_satanobf_vm*.pyd")) or list(output.glob("_satanobf_vm*.so"))
    assert len(runtime_files) == 1
    assert (output / "main.py").is_file()
    assert (output / "pkg" / "__init__.py").is_file()
    assert (output / "pkg" / "worker.py").is_file()
    assert not list(output.rglob("*.sha256"))

    monkeypatch.syspath_prepend(str(output))
    namespace = runpy.run_path(str(output / "main.py"))
    assert namespace["RESULT"] == 42
