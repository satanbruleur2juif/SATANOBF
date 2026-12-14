from __future__ import annotations

import json
from pathlib import Path

import pytest

from satanobf.licensing import (
    LicenseError,
    generate_keypair,
    get_machine_id,
    issue_license,
    render_license_guard,
    sign_runtime_hash,
    verify_license,
)


def test_ed25519_machine_bound_license_round_trip(tmp_path: Path):
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    license_file = tmp_path / "SATANOBF.license"
    generate_keypair(private_key, public_key, password="local-test-password")
    machine = "a" * 64
    issue_license(
        private_key,
        license_file,
        product="test-product",
        machine_id=machine,
        expires="2099-12-31",
        subject="test customer",
        features=["pro", "native"],
        password="local-test-password",
    )
    payload = verify_license(
        license_file, public_key, machine_id=machine, product="test-product"
    )
    assert payload["subject"] == "test customer"
    assert payload["features"] == ["native", "pro"]


def test_license_rejects_wrong_machine_and_wrong_product(tmp_path: Path):
    private_key, public_key = tmp_path / "private.pem", tmp_path / "public.pem"
    license_file = tmp_path / "license.json"
    generate_keypair(private_key, public_key)
    issue_license(private_key, license_file, product="alpha", machine_id="b" * 64)
    with pytest.raises(LicenseError, match="different machine"):
        verify_license(license_file, public_key, machine_id="c" * 64)
    with pytest.raises(LicenseError, match="different product"):
        verify_license(
            license_file, public_key, machine_id="b" * 64, product="beta"
        )


def test_license_detects_payload_tampering(tmp_path: Path):
    private_key, public_key = tmp_path / "private.pem", tmp_path / "public.pem"
    license_file = tmp_path / "license.json"
    generate_keypair(private_key, public_key)
    issue_license(private_key, license_file, product="alpha")
    document = json.loads(license_file.read_text(encoding="utf-8"))
    document["payload"]["product"] = "tampered"
    license_file.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(LicenseError, match="signature"):
        verify_license(license_file, public_key)


def test_generated_guard_verifies_license_and_masks_verification_material(tmp_path: Path, monkeypatch):
    private_key, public_key = tmp_path / "private.pem", tmp_path / "public.pem"
    license_file = tmp_path / "SATANOBF.license"
    generate_keypair(private_key, public_key)
    issue_license(
        private_key, license_file, product="guard-test", machine_id=get_machine_id(),
        expires="2099-12-31",
    )
    from satanobf.licensing import load_public_key

    guard = render_license_guard(
        load_public_key(public_key),
        product="guard-test",
        entrypoint="v1",
    )
    assert "public_key" not in guard.lower()
    assert "Ed25519PublicKey" not in guard
    assert "#" not in guard
    assert "def v1():" in guard
    script = tmp_path / "protected.py"
    script.write_text(guard + "\nVALUE = 42\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    namespace = {"__file__": str(script), "__name__": "__main__"}
    exec(compile(script.read_text(encoding="utf-8"), str(script), "exec"), namespace)
    assert namespace["VALUE"] == 42


def test_machine_id_is_a_fixed_width_hash():
    result = get_machine_id()
    assert len(result) == 64
    assert all(char in "0123456789abcdef" for char in result)



def test_runtime_digest_uses_ed25519_signature(tmp_path: Path):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    private_key = tmp_path / "runtime-private.pem"
    public_key = tmp_path / "runtime-public.pem"
    generate_keypair(private_key, public_key, password="runtime-password")
    digest = "a" * 64
    raw_public, signature = sign_runtime_hash(
        digest, private_key, password="runtime-password"
    )

    verifier = Ed25519PublicKey.from_public_bytes(raw_public)
    verifier.verify(signature, bytes.fromhex(digest))
    with pytest.raises(InvalidSignature):
        verifier.verify(signature, bytes.fromhex("b" * 64))


def test_runtime_digest_signing_rejects_malformed_hash(tmp_path: Path):
    private_key = tmp_path / "runtime-private.pem"
    public_key = tmp_path / "runtime-public.pem"
    generate_keypair(private_key, public_key)
    with pytest.raises(LicenseError, match="64-character lowercase hex"):
        sign_runtime_hash("not-a-digest", private_key)
