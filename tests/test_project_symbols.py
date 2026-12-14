from pathlib import Path
import runpy

from satanobf import ObfuscationOptions
from satanobf.core import obfuscate_project


def _make_package(root: Path, package: str) -> Path:
    project = root / package
    project.mkdir()
    (project / "__init__.py").write_text("", encoding="utf-8")
    return project


def test_project_private_renaming_updates_relative_imports_and_keywords(
    tmp_path: Path, monkeypatch
):
    package = "_satanobf_cross_module"
    project = _make_package(tmp_path, package)
    (project / "worker.py").write_text(
        "def _calculate(left, right):\n"
        "    return left + right\n",
        encoding="utf-8",
    )
    (project / "main.py").write_text(
        "from .worker import _calculate\n"
        "RESULT = _calculate(left=19, right=23)\n",
        encoding="utf-8",
    )

    output = tmp_path / "dist"
    results = obfuscate_project(
        project,
        output,
        options=ObfuscationOptions(rename_locals=False, rename_private=True),
    )

    worker = (output / package / "worker.py").read_text(encoding="utf-8")
    main = (output / package / "main.py").read_text(encoding="utf-8")
    assert "_calculate" not in worker
    assert "from .worker import " in main
    assert "as _calculate" in main
    assert results["worker.py"].mapping
    assert results["main.py"].mapping == {}

    monkeypatch.syspath_prepend(str(output))
    namespace = runpy.run_module(f"{package}.main", run_name="__main__")
    assert namespace["RESULT"] == 42


def test_project_module_import_keeps_target_private_names_unchanged(
    tmp_path: Path, monkeypatch
):
    package = "_satanobf_module_import"
    project = _make_package(tmp_path, package)
    (project / "worker.py").write_text(
        "def _calculate():\n"
        "    return 42\n",
        encoding="utf-8",
    )
    (project / "main.py").write_text(
        f"import {package}.worker\n"
        f"RESULT = {package}.worker._calculate()\n",
        encoding="utf-8",
    )

    output = tmp_path / "dist"
    results = obfuscate_project(
        project,
        output,
        options=ObfuscationOptions(rename_locals=False, rename_private=True),
    )

    worker = (output / package / "worker.py").read_text(encoding="utf-8")
    assert "def _calculate(" in worker
    assert any("module or wildcard imports" in warning for warning in results["worker.py"].warnings)

    monkeypatch.syspath_prepend(str(output))
    namespace = runpy.run_module(f"{package}.main", run_name="__main__")
    assert namespace["RESULT"] == 42


def test_project_reflection_skips_private_symbol_renaming_safely(tmp_path: Path):
    package = "_satanobf_reflection"
    project = _make_package(tmp_path, package)
    (project / "worker.py").write_text(
        "def _calculate():\n"
        "    return 42\n",
        encoding="utf-8",
    )
    (project / "main.py").write_text(
        "from .worker import _calculate\n"
        "VALUE = globals()\n",
        encoding="utf-8",
    )

    output = tmp_path / "dist"
    results = obfuscate_project(
        project,
        output,
        options=ObfuscationOptions(rename_locals=False, rename_private=True),
    )

    worker = (output / package / "worker.py").read_text(encoding="utf-8")
    assert "def _calculate(" in worker
    assert any("reflection" in warning for warning in results["worker.py"].warnings)



def test_project_imported_function_keeps_parameters_when_used_indirectly(
    tmp_path: Path, monkeypatch
):
    package = "_satanobf_indirect_import"
    project = _make_package(tmp_path, package)
    (project / "worker.py").write_text(
        "def _calculate(left, right):\n"
        "    return left + right\n",
        encoding="utf-8",
    )
    (project / "main.py").write_text(
        "from .worker import _calculate\n"
        "operation = _calculate\n"
        "RESULT = operation(left=19, right=23)\n",
        encoding="utf-8",
    )

    output = tmp_path / "dist"
    obfuscate_project(
        project,
        output,
        options=ObfuscationOptions(rename_locals=False, rename_private=True),
    )

    worker = (output / package / "worker.py").read_text(encoding="utf-8")
    assert "def _calculate(" not in worker
    assert "left" in worker and "right" in worker

    monkeypatch.syspath_prepend(str(output))
    namespace = runpy.run_module(f"{package}.main", run_name="__main__")
    assert namespace["RESULT"] == 42


def test_project_imported_function_updates_aliased_direct_keyword_calls(
    tmp_path: Path, monkeypatch
):
    package = "_satanobf_aliased_import"
    project = _make_package(tmp_path, package)
    (project / "worker.py").write_text(
        "def _calculate(left, right):\n"
        "    return left + right\n",
        encoding="utf-8",
    )
    (project / "main.py").write_text(
        "from .worker import _calculate as calculate\n"
        "RESULT = calculate(left=19, right=23)\n",
        encoding="utf-8",
    )

    output = tmp_path / "dist"
    obfuscate_project(
        project,
        output,
        options=ObfuscationOptions(rename_locals=False, rename_private=True),
    )

    worker = (output / package / "worker.py").read_text(encoding="utf-8")
    main = (output / package / "main.py").read_text(encoding="utf-8")
    assert "def _calculate(" not in worker
    assert "as calculate" in main

    monkeypatch.syspath_prepend(str(output))
    namespace = runpy.run_module(f"{package}.main", run_name="__main__")
    assert namespace["RESULT"] == 42



def test_project_does_not_rewrite_keyword_arguments_for_shadowed_imports(
    tmp_path: Path, monkeypatch
):
    package = "_satanobf_shadowed_import"
    project = _make_package(tmp_path, package)
    (project / "worker.py").write_text(
        "def _calculate(left, right):\n"
        "    return left + right\n",
        encoding="utf-8",
    )
    (project / "main.py").write_text(
        "from .worker import _calculate\n"
        "def _calculate(left, right):\n"
        "    return left * right\n"
        "RESULT = _calculate(left=6, right=7)\n",
        encoding="utf-8",
    )

    output = tmp_path / "dist"
    obfuscate_project(
        project,
        output,
        options=ObfuscationOptions(rename_locals=False, rename_private=True),
    )

    monkeypatch.syspath_prepend(str(output))
    namespace = runpy.run_module(f"{package}.main", run_name="__main__")
    assert namespace["RESULT"] == 42
