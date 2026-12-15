from __future__ import annotations

import importlib
import sys
from pathlib import Path

import pytest

from satanobf.native import build_native_runtime


def test_native_runtime_builds_for_current_interpreter(tmp_path: Path, monkeypatch):
    extension_path = build_native_runtime(tmp_path)
    assert extension_path.is_file()
    assert extension_path.suffix in {".pyd", ".so", ".dylib"}
    monkeypatch.syspath_prepend(str(tmp_path))
    importlib.invalidate_caches()
    native = importlib.import_module("_satanobf_runtime")
    data = bytes([0x10, 0x20, 0x30])
    mask = bytes([0x55, 0xAA, 0x0F])
    assert native.xor_bytes(data, mask) == bytes(
        [0x10 ^ 0x55, 0x20 ^ 0xAA, 0x30 ^ 0x0F]
    )
    with pytest.raises(ValueError):
        native.xor_bytes(data, b"short")
    sys.modules.pop("_satanobf_runtime", None)



def test_vm_runtime_rejects_legacy_extension_before_loading(tmp_path: Path, monkeypatch):
    from satanobf.native import _vm_runtime_is_loadable

    extension = tmp_path / "_satanobf_vm.pyd"
    extension.write_bytes(b"legacy-runtime-without-v2-marker")
    monkeypatch.setattr(
        "satanobf.native.importlib.util.spec_from_file_location",
        lambda *args: pytest.fail("Legacy runtime should not be loaded"),
    )

    assert _vm_runtime_is_loadable(extension) is False


@pytest.mark.parametrize("runtime_version", [None, 1, 2])
def test_vm_runtime_reuse_requires_current_xor_format(
    tmp_path: Path, monkeypatch, runtime_version
):
    from importlib.machinery import ModuleSpec

    from satanobf.native import _vm_runtime_is_loadable
    from satanobf.version import VM_XOR_FORMAT_VERSION

    extension = tmp_path / "_satanobf_vm.pyd"
    extension.write_bytes(b"test-runtimeSOBF_XOR_FORMAT_VERSION=2")

    class Loader:
        def create_module(self, spec):
            return None

        def exec_module(self, module):
            module.__satanobf_exec__ = lambda *args: None
            if runtime_version is not None:
                module.SOBF_XOR_FORMAT_VERSION = runtime_version

    spec = ModuleSpec("_satanobf_vm", Loader())
    monkeypatch.setattr(
        "satanobf.native.importlib.util.spec_from_file_location",
        lambda name, path: spec,
    )

    assert _vm_runtime_is_loadable(extension) is (runtime_version == VM_XOR_FORMAT_VERSION)
