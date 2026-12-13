from pathlib import Path

from satanobf.cli import main


def test_cli_obfuscate_single_file(tmp_path: Path):
    source = tmp_path / "input.py"
    output = tmp_path / "dist"
    source.write_text("def f():\n    local_name = 6\n    return local_name\nVALUE=f()\n", encoding="utf-8")

    assert main(["obfuscate", str(source), "-o", str(output)]) == 0
    result = output / "input.py"
    assert result.exists()
    namespace = {}
    exec(result.read_text(encoding="utf-8"), namespace)
    assert namespace["VALUE"] == 6


def test_cli_version(capsys):
    assert main(["info"]) == 0
    assert "SATANOBF 1.0.0" in capsys.readouterr().out
