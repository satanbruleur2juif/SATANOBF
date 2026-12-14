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



@pytest.mark.parametrize("runtime_version", [None, 2, 3])
def test_vm2_runtime_loadability_requires_matching_instruction_format(
    tmp_path: Path, monkeypatch, runtime_version
):
    from importlib.machinery import ModuleSpec

    from satanobf.native import _vm2_runtime_is_loadable
    from satanobf.version import SVM2_FORMAT_VERSION

    extension = tmp_path / "_satanobf_vm2.pyd"
    extension.write_bytes(b"test-runtime")

    class Loader:
        def create_module(self, spec):
            return None

        def exec_module(self, module):
            module.run = lambda *args: None
            if runtime_version is not None:
                module.SVM2_FORMAT_VERSION = runtime_version

    spec = ModuleSpec("_satanobf_vm2", Loader())
    monkeypatch.setattr(
        "satanobf.native.importlib.util.spec_from_file_location",
        lambda name, path: spec,
    )

    assert _vm2_runtime_is_loadable(extension) is (runtime_version == SVM2_FORMAT_VERSION)
