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



