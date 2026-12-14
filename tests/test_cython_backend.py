from __future__ import annotations

import runpy
from pathlib import Path

import pytest

from satanobf.cython_backend import build_cython_module, render_cython_loader


def test_cython_module_builds_and_loader_executes(tmp_path: Path):
    pytest.importorskip("Cython")
    source = (
        "VALUE = 42\n"
        "def multiply(left, right):\n"
        "    return left * right\n"
    )
    module_name, binary = build_cython_module(source, tmp_path, optimization=0)
    loader = tmp_path / "protected.py"
    loader.write_text(render_cython_loader(module_name, binary), encoding="utf-8")
    namespace = runpy.run_path(str(loader))
    assert namespace["VALUE"] == 42
    assert namespace["multiply"](6, 7) == 42
    assert binary.exists()
