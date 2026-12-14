from pathlib import Path

from satanobf import ObfuscationOptions, obfuscate_file, obfuscate_project, write_mapping


def test_obfuscate_file_writes_valid_source(tmp_path: Path):
    source = tmp_path / "input.py"
    output = tmp_path / "dist" / "output.py"
    source.write_text("def f():\n    local_name = 2\n    return local_name\nVALUE=f()\n", encoding="utf-8")

    result = obfuscate_file(source, output)
    assert output.exists()
    namespace = {}
    exec(output.read_text(encoding="utf-8"), namespace)
    assert namespace["VALUE"] == 2
    assert result.mapping



def test_obfuscate_file_refuses_to_overwrite_original(tmp_path: Path):
    from satanobf.exceptions import InputPathError

    source = tmp_path / "main.py"
    source.write_text("VALUE = 1\n", encoding="utf-8")
    try:
        obfuscate_file(source, source)
    except InputPathError as exc:
        assert "must not overwrite" in str(exc)
    else:
        raise AssertionError("Expected InputPathError")


def test_obfuscate_project_preserves_relative_paths_and_skips_caches(tmp_path: Path):
    project = tmp_path / "project"
    (project / "pkg").mkdir(parents=True)
    (project / "__pycache__").mkdir()
    (project / "pkg" / "__init__.py").write_text("VALUE = 1\n", encoding="utf-8")
    (project / "pkg" / "module.py").write_text(
        "def f():\n    hidden = 9\n    return hidden\nVALUE=f()\n",
        encoding="utf-8",
    )
    (project / "__pycache__" / "ignored.py").write_text("BAD = True\n", encoding="utf-8")

    output = tmp_path / "out"
    result = obfuscate_project(project, output)

    assert set(result) == {"pkg/__init__.py", "pkg/module.py"}
    assert (output / "pkg" / "__init__.py").exists()
    assert (output / "pkg" / "module.py").exists()
    assert not (output / "__pycache__").exists()


def test_mapping_file_is_written(tmp_path: Path):
    source = tmp_path / "script.py"
    output = tmp_path / "out.py"
    source.write_text("def f():\n    private_name = 1\n    return private_name\n", encoding="utf-8")
    result = obfuscate_file(source, output)
    mapping_path = tmp_path / "private-map.json"

    write_mapping(mapping_path, {"script.py": result})
    assert mapping_path.exists()
    assert "private_name" in mapping_path.read_text(encoding="utf-8")


def test_project_copy_data_skips_python_and_common_secret_files(tmp_path: Path):
    from satanobf.core import copy_project_data

    project = tmp_path / "project"
    project.mkdir()
    (project / "asset.txt").write_text("asset", encoding="utf-8")
    (project / ".env").write_text("TOKEN=do-not-copy", encoding="utf-8")
    (project / "main.py").write_text("print('ok')", encoding="utf-8")

    output = tmp_path / "out"
    copied = copy_project_data(project, output)

    assert copied == 1
    assert (output / "asset.txt").exists()
    assert not (output / ".env").exists()
    assert not (output / "main.py").exists()



def test_project_private_imports_are_renamed_across_modules(tmp_path: Path):
    import runpy
    import sys

    from satanobf import ObfuscationOptions

    project = tmp_path / "project"
    package = project / "private_project_pkg"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "worker.py").write_text(
        "def _calculate(value):\n    return value * 2\n",
        encoding="utf-8",
    )
    (project / "main.py").write_text(
        "from private_project_pkg.worker import _calculate\nRESULT = _calculate(value=21)\n",
        encoding="utf-8",
    )

    output = tmp_path / "dist"
    result = obfuscate_project(
        project, output,
        options=ObfuscationOptions(rename_locals=False, rename_private=True),
    )
    worker_text = (output / "private_project_pkg" / "worker.py").read_text(encoding="utf-8")
    main_text = (output / "main.py").read_text(encoding="utf-8")
    assert "def _calculate" not in worker_text
    assert "from private_project_pkg.worker import " in main_text
    assert " as _calculate" in main_text

    sys.path.insert(0, str(output))
    try:
        namespace = runpy.run_path(str(output / "main.py"))
    finally:
        sys.path.remove(str(output))
    assert namespace["RESULT"] == 42
    assert result["private_project_pkg/worker.py"].mapping["<module-definitions>"]["_calculate"]


def test_project_private_imports_support_module_alias_and_relative_import(tmp_path: Path):
    import runpy
    import sys

    from satanobf import ObfuscationOptions

    project = tmp_path / "project"
    package = project / "private_relative_pkg"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "worker.py").write_text(
        "def _calculate(value):\n    return value * 2\n",
        encoding="utf-8",
    )
    (package / "main.py").write_text(
        "import private_relative_pkg.worker as worker\n"
        "import private_relative_pkg.worker\n"
        "from .worker import _calculate as local_calculate\n"
        "RESULT = worker._calculate(value=10) + "
        "private_relative_pkg.worker._calculate(value=11) - local_calculate(value=0)\n",
        encoding="utf-8",
    )

    output = tmp_path / "dist"
    obfuscate_project(
        project, output,
        options=ObfuscationOptions(rename_locals=False, rename_private=True),
    )

    sys.path.insert(0, str(output))
    try:
        namespace = runpy.run_module("private_relative_pkg.main", run_name="__main__")
    finally:
        sys.path.remove(str(output))
    assert namespace["RESULT"] == 42


def test_project_private_renaming_is_disabled_for_reflection(tmp_path: Path):
    from satanobf import ObfuscationOptions

    project = tmp_path / "project"
    package = project / "reflection_project_pkg"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "worker.py").write_text(
        "def _calculate(value):\n    return value * 2\n",
        encoding="utf-8",
    )
    (project / "main.py").write_text(
        "import reflection_project_pkg.worker as worker\n"
        "RESULT = getattr(worker, '_calculate')(21)\n",
        encoding="utf-8",
    )

    output = tmp_path / "dist"
    results = obfuscate_project(
        project, output,
        options=ObfuscationOptions(rename_locals=False, rename_private=True),
    )
    worker_text = (output / "reflection_project_pkg" / "worker.py").read_text(encoding="utf-8")
    assert "def _calculate" in worker_text
    assert any("Project-wide private renaming was skipped" in warning
               for warning in results["reflection_project_pkg/worker.py"].warnings)


def test_project_private_renaming_keeps_class_methods_stable(tmp_path: Path):
    from satanobf import ObfuscationOptions

    project = tmp_path / "project"
    package = project / "pkg"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "worker.py").write_text(
        "class Worker:\n"
        "    def _run(self):\n"
        "        return 42\n",
        encoding="utf-8",
    )

    output = tmp_path / "dist"
    obfuscate_project(
        project, output,
        options=ObfuscationOptions(rename_locals=False, rename_private=True),
    )
    worker_text = (output / "pkg" / "worker.py").read_text(encoding="utf-8")
    assert "def _run" in worker_text



def test_project_private_renaming_is_disabled_for_root_package(tmp_path: Path):
    from satanobf import ObfuscationOptions

    project = tmp_path / "source_package"
    project.mkdir()
    (project / "__init__.py").write_text(
        "from .worker import _calculate\n",
        encoding="utf-8",
    )
    (project / "worker.py").write_text(
        "def _calculate(value):\n    return value * 2\n",
        encoding="utf-8",
    )

    output = tmp_path / "dist"
    results = obfuscate_project(
        project, output,
        options=ObfuscationOptions(rename_locals=False, rename_private=True),
    )
    worker_text = (output / "worker.py").read_text(encoding="utf-8")
    assert "def _calculate" in worker_text
    assert any("input root is a package" in warning
               for warning in results["worker.py"].warnings)
