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
