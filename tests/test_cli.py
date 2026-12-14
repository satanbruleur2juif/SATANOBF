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
    assert "1.7.0" in capsys.readouterr().out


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


def test_cli_rejects_xor_without_vm_runtime(tmp_path: Path):
    source = tmp_path / "input.py"
    source.write_text("VALUE = 1\n", encoding="utf-8")
    assert main(["obfuscate", str(source), "--xor", "-o", str(tmp_path / "dist")]) == 2
