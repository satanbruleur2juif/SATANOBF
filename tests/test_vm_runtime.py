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


def _run_loader(
    tmp_path: Path, payload_source: str, *, compressed: bool = True, xor_enabled: bool = False
):
    payload = create_vm_payload(
        payload_source,
        "private/local/path/sample.py",
        compressed=compressed,
        xor_enabled=xor_enabled,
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


def test_custom_base512_round_trip_uses_512_private_use_symbols():
    from satanobf.vm import _base512_decode, _base512_encode

    original = bytes(range(256)) + b"SATANOBF Base512"
    encoded = _base512_encode(original)
    assert encoded
    assert all(0xE000 <= ord(character) <= 0xE1FF for character in encoded)
    assert _base512_decode(encoded, len(original)) == original
    for length in range(260):
        sample = bytes((index * 29) & 0xFF for index in range(length))
        assert _base512_decode(_base512_encode(sample), length) == sample



def test_xor_keystream_is_bound_to_nonce_and_total_payload_length():
    from satanobf.vm import _keystream

    seed = bytes(range(32))
    nonce = bytes(range(16))
    other_nonce = bytes(reversed(range(16)))

    short_stream = _keystream(seed, nonce, 32)
    long_stream = _keystream(seed, nonce, 64)
    changed_nonce_stream = _keystream(seed, other_nonce, 64)

    assert len(short_stream) == 32
    assert len(long_stream) == 64
    assert long_stream[:32] != short_stream
    assert changed_nonce_stream != long_stream


def test_vm_loader_runs_xor_payload_with_base512_bootstrap(tmp_path: Path):
    namespace, script, extension, payload = _run_loader(
        tmp_path,
        "def answer():\n    return 40 + 2\nMESSAGE = 'native xor payload works'\n",
        xor_enabled=True,
    )
    assert payload.xor_enabled is True
    assert payload.blob.startswith(b"SOBFXOR2")
    assert namespace["answer"]() == 42
    assert namespace["MESSAGE"] == "native xor payload works"
    loader = script.read_text(encoding="utf-8")
    assert "AESGCM" not in loader
    assert "public_key" not in loader.lower()
    assert "#" not in loader
    assert "native xor payload works" not in loader
    assert not Path(str(extension) + ".sha256").exists()


def test_modified_xor_payload_is_rejected_by_native_runtime(tmp_path: Path):
    from dataclasses import replace

    payload = create_vm_payload("VALUE = 42\n", "sample.py", xor_enabled=True)
    changed = bytearray(payload.blob)
    changed[-1] ^= 0x01
    altered = replace(payload, blob=bytes(changed))
    extension = build_vm_runtime(tmp_path)
    loader = render_vm_loader(
        altered,
        extension.name,
        hashlib.sha256(extension.read_bytes()).hexdigest(),
    )
    script = tmp_path / "tampered_xor.py"
    script.write_text(loader, encoding="utf-8")
    with pytest.raises(RuntimeError, match="integrity"):
        exec(compile(loader, str(script), "exec"), {
            "__name__": "__main__",
            "__file__": str(script),
        })


def test_vm_cli_accepts_xor_and_emits_one_native_runtime(tmp_path: Path, monkeypatch):
    from satanobf.cli import main

    source = tmp_path / "source.py"
    output = tmp_path / "dist"
    source.write_text("MESSAGE = 'xor mode works'\nANSWER = 20 + 22\n", encoding="utf-8")
    assert main([
        "obfuscate", str(source), "--level", "5", "--rename-private",
        "--runtime", "vm", "--xor", "--pack", "zlib", "-o", str(output),
    ]) == 0

    loader = output / "source.py"
    runtime_files = list(output.glob("_satanobf_vm*.pyd")) or list(output.glob("_satanobf_vm*.so"))
    assert loader.is_file()
    assert len(runtime_files) == 1
    loader_text = loader.read_text(encoding="utf-8")
    assert "xor mode works" not in loader_text
    monkeypatch.syspath_prepend(str(output))
    namespace = {"__name__": "__main__", "__file__": str(loader)}
    exec(compile(loader_text, str(loader), "exec"), namespace)
    assert namespace["ANSWER"] == 42
    assert namespace["MESSAGE"] == "xor mode works"



def test_vm_loader_checks_ed25519_runtime_signature(tmp_path: Path):
    from cryptography.exceptions import InvalidSignature
    from satanobf.licensing import generate_keypair, sign_runtime_hash

    private_key = tmp_path / "runtime-private.pem"
    public_key = tmp_path / "runtime-public.pem"
    generate_keypair(private_key, public_key)
    extension = build_vm_runtime(tmp_path)
    digest = hashlib.sha256(extension.read_bytes()).hexdigest()
    raw_public, signature = sign_runtime_hash(digest, private_key)
    payload = create_vm_payload("VALUE = 42", "sample.py")

    loader = render_vm_loader(
        payload, extension.name, digest,
        runtime_public_key=raw_public, runtime_signature=signature,
    )
    script = tmp_path / "signed.py"
    script.write_text(loader, encoding="utf-8")
    namespace = {"__name__": "__main__", "__file__": str(script)}
    exec(compile(loader, str(script), "exec"), namespace)
    assert namespace["VALUE"] == 42

    invalid_signature = bytes((signature[0] ^ 1,)) + signature[1:]
    invalid_loader = render_vm_loader(
        payload, extension.name, digest,
        runtime_public_key=raw_public, runtime_signature=invalid_signature,
    )
    with pytest.raises(InvalidSignature):
        exec(compile(invalid_loader, str(script), "exec"), {
            "__name__": "__main__", "__file__": str(script),
        })


def test_vm_loader_uses_argon2id_password_without_embedding_secret(tmp_path: Path, monkeypatch):
    secret = "a-long-test-secret-for-satanobf"
    monkeypatch.setenv("SATANOBF_TEST_SECRET", secret)
    payload = create_vm_payload(
        "VALUE = 40 + 2\n", "sample.py",
        encryption_password=secret.encode("utf-8"),
    )
    assert payload.password_based is True
    assert payload.key is None
    extension = build_vm_runtime(tmp_path)
    loader = render_vm_loader(
        payload, extension.name, hashlib.sha256(extension.read_bytes()).hexdigest(),
        encryption_password_env="SATANOBF_TEST_SECRET",
    )
    assert secret not in loader
    script = tmp_path / "password_protected.py"
    script.write_text(loader, encoding="utf-8")
    namespace = {"__name__": "__main__", "__file__": str(script)}
    exec(compile(loader, str(script), "exec"), namespace)
    assert namespace["VALUE"] == 42

    monkeypatch.setenv("SATANOBF_TEST_SECRET", "wrong-secret")
    with pytest.raises(Exception):
        exec(compile(loader, str(script), "exec"), {
            "__name__": "__main__", "__file__": str(script),
        })


def test_vm_password_encryption_rejects_empty_secret():
    with pytest.raises(ValueError, match="cannot be empty"):
        create_vm_payload("VALUE = 1", "sample.py", encryption_password=b"")
