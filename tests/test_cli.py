from pathlib import Path
from satanobf.cli import main


def test_cli_levels_create_transformed_output(tmp_path: Path):
    source = tmp_path / "input.py"
    output = tmp_path / "dist"
    source.write_text("MESSAGE='hello'\nNUMBER=123\n", encoding="utf-8")
    assert main(["obfuscate", str(source), "--level", "5", "-o", str(output)]) == 0
    generated = output / "input.py"
    assert generated.exists()
    text = generated.read_text(encoding="utf-8")
    assert "hello" not in text
    assert "NUMBER = 123" not in text


def test_cli_info(capsys):
    assert main(["info"]) == 0
    assert "2.1.1" in capsys.readouterr().out


def test_cli_default_level_three_encodes_literals(tmp_path: Path):
    source = tmp_path / "input.py"
    output = tmp_path / "dist"
    source.write_text("MESSAGE='keep this hidden'\nNUMBER=731\n", encoding="utf-8")
    assert main(["obfuscate", str(source), "-o", str(output)]) == 0
    generated = output / "input.py"
    transformed = generated.read_text(encoding="utf-8")
    assert "keep this hidden" not in transformed
    assert "NUMBER = 731" not in transformed


def test_cli_pyc_option_creates_bytecode(tmp_path: Path):
    source = tmp_path / "input.py"
    output = tmp_path / "dist"
    source.write_text("VALUE = 81\n", encoding="utf-8")
    assert main(["obfuscate", str(source), "--pyc", "-o", str(output)]) == 0
    assert list((output / "__pycache__").glob("input.*.pyc"))


def test_cli_source_xor_works_without_vm_or_companion_runtime(tmp_path: Path):
    import runpy

    source = tmp_path / "input.py"
    output = tmp_path / "dist"
    source.write_text(
        "MESSAGE = 'source xor works'\n"
        "NUMBER = 1234567\n"
        "DATA = b'payload\\x00\\xff'\n"
        "RATIO = 0.1\n"
        "def repeat():\n"
        "    for _ in range(15):\n"
        "        len('inside loop')\n"
        "repeat()\n",
        encoding="utf-8",
    )
    assert main([
        "obfuscate", str(source), "--level", "5", "--xor",
        "--runtime", "none", "--verify", "-o", str(output),
    ]) == 0
    generated = output / "input.py"
    transformed = generated.read_text(encoding="utf-8")
    assert "source xor works" not in transformed
    assert "satanobf_runtime" not in transformed
    assert not (output / "satanobf_runtime.py").exists()
    assert not list(output.glob("_satanobf_vm*"))
    namespace = runpy.run_path(str(generated))
    assert namespace["MESSAGE"] == "source xor works"
    assert namespace["NUMBER"] == 1234567
    assert namespace["DATA"] == b"payload\x00\xff"
    assert namespace["RATIO"].hex() == (0.1).hex()


def test_obfuscate_all_uses_current_directory_without_folder_argument(tmp_path: Path, monkeypatch):
    from satanobf.cli import main

    project = tmp_path / "my_project"
    nested = project / "package"
    nested.mkdir(parents=True)
    (project / "main.py").write_text("MESSAGE = 'root source'\n", encoding="utf-8")
    (nested / "worker.py").write_text("VALUE = 40 + 2\n", encoding="utf-8")
    (project / "notes.txt").write_text("not Python", encoding="utf-8")
    monkeypatch.chdir(project)

    assert main(["obfuscate-all", "--level", "5"]) == 0

    output = tmp_path / "my_project_satanobf"
    assert (output / "main.py").is_file()
    assert (output / "package" / "worker.py").is_file()
    assert not (output / "notes.txt").exists()
    assert (output / "satanobf_runtime.py").is_file()


def test_all_alias_accepts_vm_xor_without_folder_argument(tmp_path: Path, monkeypatch):
    from satanobf.cli import main

    project = tmp_path / "project"
    project.mkdir()
    (project / "main.py").write_text("RESULT = 6 * 7\n", encoding="utf-8")
    monkeypatch.chdir(project)

    assert main(["all", "--level", "5", "--runtime", "vm", "--xor"]) == 0

    output = tmp_path / "project_satanobf"
    assert (output / "main.py").is_file()
    runtime_files = list(output.glob("_satanobf_vm*.pyd")) or list(output.glob("_satanobf_vm*.so"))
    assert len(runtime_files) == 1



def test_build_runtime_all_builds_every_native_runtime(tmp_path: Path, monkeypatch):
    import satanobf.cli as cli

    called = []
    monkeypatch.setattr(cli, "_copy_runtime_helper", lambda output: called.append("helper"))
    monkeypatch.setattr(cli, "build_native_runtime", lambda output: called.append("native") or tmp_path / "native.pyd")
    monkeypatch.setattr(cli, "build_vm_runtime", lambda output: called.append("vm") or tmp_path / "vm.pyd")

    assert cli.main(["build-runtime", "--kind", "all", "-o", str(tmp_path)]) == 0
    assert called == ["helper", "native", "vm"]



def test_check_validates_python_syntax_without_runtime_selector(tmp_path: Path):
    source = tmp_path / "valid.py"
    source.write_text("VALUE = 42\n", encoding="utf-8")
    assert main(["check", str(source)]) == 0


def test_cli_no_longer_offers_vm2_runtime():
    import pytest

    with pytest.raises(SystemExit) as exc:
        main(["obfuscate", "input.py", "--runtime", "vm2"])
    assert exc.value.code == 2


def test_cli_build_report_contains_transform_summary(tmp_path: Path):
    import json

    source = tmp_path / "input.py"
    output = tmp_path / "dist"
    report = tmp_path / "reports" / "build.json"
    source.write_text(
        "def _hidden(value):\n    return len([value]) + 1\nRESULT = _hidden(4)\n",
        encoding="utf-8",
    )
    assert main([
        "obfuscate", str(source), "--level", "5", "--rename-private",
        "--report", str(report), "-o", str(output),
    ]) == 0
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data["runtime"] == "python"
    assert data["summary"]["files"] == 1
    assert data["summary"]["renamed_items"] > 0
    assert data["files"][0]["output_bytes"] > 0


def test_cli_verify_checks_generated_python_and_runtime_helper(tmp_path: Path):
    source = tmp_path / "input.py"
    output = tmp_path / "dist"
    source.write_text("MESSAGE = 'hello'\n", encoding="utf-8")
    assert main([
        "obfuscate", str(source), "--level", "5", "--verify", "-o", str(output),
    ]) == 0
    assert (output / "input.py").is_file()
    assert (output / "satanobf_runtime.py").is_file()



def test_cli_verify_creates_runtime_helper_for_bytes_and_floats(tmp_path: Path):
    source = tmp_path / "input.py"
    output = tmp_path / "dist"
    source.write_text("DATA = b'hello'\nVALUE = 1.25\n", encoding="utf-8")
    assert main([
        "obfuscate", str(source), "--bytes", "--floats",
        "--verify", "-o", str(output),
    ]) == 0
    assert (output / "input.py").is_file()
    assert (output / "satanobf_runtime.py").is_file()


def test_cli_to_rust_generates_source(tmp_path: Path):
    source = tmp_path / "hello.py"
    source.write_text('print("hello")\n', encoding="utf-8")
    output = tmp_path / "dist"
    assert main(["obfuscate", str(source), "--to-rust", "-o", str(output)]) == 0
    generated = output / "hello.rs"
    assert generated.is_file()
    assert "fn main()" in generated.read_text(encoding="utf-8")


def test_cli_compile_requires_to_rust(tmp_path: Path):
    source = tmp_path / "hello.py"
    source.write_text("print(1)\n", encoding="utf-8")
    assert main(["obfuscate", str(source), "--compile", "-o", str(tmp_path / "dist")]) == 2


def test_cli_rust_compile_uses_selected_compiler(tmp_path: Path, monkeypatch):
    from types import SimpleNamespace
    import satanobf.cli as cli

    source = tmp_path / "hello.py"
    source.write_text("print(42)\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    output = Path("relative-dist")

    def fake_run(command, **kwargs):
        assert Path(command[-3]).is_absolute()
        assert Path(command[-1]).is_absolute()
        Path(command[-1]).write_bytes(b"MZfake executable")
        assert Path(kwargs["cwd"]).is_absolute()
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    assert cli.main([
        "obfuscate", str(source), "--to-rust", "--compile",
        "--rustc", "fake-rustc", "-o", str(output), "--verify",
    ]) == 0
    assert (tmp_path / output / "hello.rs").is_file()
    expected = tmp_path / output / ("hello.exe" if cli.os.name == "nt" else "hello")
    assert expected.is_file()


def test_failed_rust_compile_preserves_previous_executable(tmp_path: Path, monkeypatch, capsys):
    from types import SimpleNamespace
    import satanobf.cli as cli

    source = tmp_path / "hello.py"
    source.write_text("print(42)\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    output = Path("relative-dist")
    output.mkdir()
    existing = output / ("hello.exe" if cli.os.name == "nt" else "hello")
    existing.write_bytes(b"previous build")

    def failed_run(command, **kwargs):
        return SimpleNamespace(returncode=1, stdout="", stderr="intentional compiler failure")

    monkeypatch.setattr(cli.subprocess, "run", failed_run)
    assert cli.main([
        "obfuscate", str(source), "--to-rust", "--compile",
        "--rustc", "fake-rustc", "-o", str(output),
    ]) == 2
    assert existing.read_bytes() == b"previous build"
    assert not list(output.glob(".*.satanobf-tmp*"))
    assert "intentional compiler failure" in capsys.readouterr().err


def test_encryption_password_option_requires_runtime_secret(tmp_path: Path, monkeypatch, capsys):
    source = tmp_path / "secret.py"
    source.write_text("VALUE = 42\n", encoding="utf-8")
    monkeypatch.delenv("SATANOBF_TEST_SECRET", raising=False)
    assert main([
        "obfuscate", str(source), "--runtime", "vm",
        "--encryption-password-env", "SATANOBF_TEST_SECRET",
        "-o", str(tmp_path / "dist"),
    ]) == 2
    assert "missing or empty" in capsys.readouterr().err
