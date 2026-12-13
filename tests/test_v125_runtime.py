from __future__ import annotations

import runpy
from hashlib import blake2s
from pathlib import Path

from satanobf import ObfuscationOptions, obfuscate_source
from satanobf.cli import main


def test_runtime_module_and_builtin_aliases_preserve_behavior(monkeypatch, tmp_path: Path):
    runtime_source = Path(__file__).parents[1] / "src" / "satanobf" / "runtime.py"
    (tmp_path / "satanobf_runtime.py").write_text(
        runtime_source.read_text(encoding="utf-8"), encoding="utf-8"
    )
    monkeypatch.syspath_prepend(str(tmp_path))

    source = 'print("hello", 123)\nVALUE = len([1, 2, 3])\n'
    result = obfuscate_source(
        source,
        options=ObfuscationOptions(
            encode_strings=True,
            encode_numbers=True,
            encoding_rounds=3,
            use_runtime=True,
            rename_builtins=True,
        ),
    )
    assert "print" not in result.code
    assert "v1(" in result.code
    assert result.mapping["<builtins>"]["print"] == "v1"
    namespace = {}
    exec(result.code, namespace)
    assert namespace["VALUE"] == 3


def test_builtin_shadowing_is_not_renamed():
    source = (
        "def local_print(value):\n"
        "    print = lambda item: item\n"
        "    return print(value)\n"
        "VALUE = local_print('kept')\n"
    )
    result = obfuscate_source(source, options=ObfuscationOptions(rename_builtins=True))
    namespace = {}
    exec(result.code, namespace)
    assert namespace["VALUE"] == "kept"
    assert "print =" in result.code


def test_runtime_python_fallback_decodes_values():
    from satanobf.runtime import decode_int, decode_text, native_available

    def encode(raw: bytes, seed: bytes) -> bytes:
        mask = bytearray()
        counter = 0
        while len(mask) < len(raw):
            mask.extend(blake2s(counter.to_bytes(8, "big"), key=seed, digest_size=32).digest())
            counter += 1
        return bytes(value ^ mask[index] for index, value in enumerate(raw))

    seed = bytes(range(32))
    text = "runtime works"
    encoded_text = encode(text.encode("utf-8"), seed)
    assert decode_text(encoded_text, seed) == text

    number = 987654
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
    encoded_number = encode(raw, seed)
    assert decode_int(encoded_number, seed) == number
    assert isinstance(native_available(), bool)


def test_cli_copies_python_runtime_for_obfuscated_output(tmp_path: Path, monkeypatch):
    source = tmp_path / "main.py"
    output = tmp_path / "dist"
    source.write_text("print('runtime copied')\nVALUE = 123\n", encoding="utf-8")
    assert main([
        "obfuscate", str(source), "--level", "5", "--runtime", "python", "-o", str(output)
    ]) == 0
    runtime_output = output / "satanobf_runtime.py"
    assert runtime_output.is_file()
    original_runtime = Path(__file__).parents[1] / "src" / "satanobf" / "runtime.py"
    assert runtime_output.read_text(encoding="utf-8") != original_runtime.read_text(encoding="utf-8")
    monkeypatch.syspath_prepend(str(output))
    namespace = runpy.run_path(str(output / "main.py"))
    assert namespace["VALUE"] == 123


def test_builtin_alias_avoids_imported_v1_name():
    source = (
        "import math as v1\n"
        "VALUE = print('safe')\n"
        "ROOT = v1.sqrt(9)\n"
    )
    result = obfuscate_source(source, options=ObfuscationOptions(rename_builtins=True))
    assert "v1 =" not in result.code
    namespace = {}
    exec(result.code, namespace)
    assert namespace["ROOT"] == 3
