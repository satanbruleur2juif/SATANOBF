import shutil
import subprocess
from pathlib import Path

import pytest

from satanobf.rust_backend import RustTranspileError, transpile_python_to_rust


def test_translates_typed_function_and_main_guard():
    source = '''
def add(left: int, right: int) -> int:
    return left + right

if __name__ == "__main__":
    print(add(40, 2))
'''
    output = transpile_python_to_rust(source, "sample.py")
    assert "fn add(left: i64, right: i64) -> i64" in output
    assert "fn main()" in output
    assert "println!" in output


def test_translates_strings_fstrings_and_range():
    source = '''
name = "world"
for index in range(3):
    print(f"hello {name} {index}")
'''
    output = transpile_python_to_rust(source)
    assert "String::from" in output
    assert "format!" in output
    assert "for __satanobf_range_" in output


@pytest.mark.parametrize("source", [
    "import os\n",
    "x = 1\nif x:\n    print(x)\n",
    "def add(a, b):\n    return a + b\n",
    "x = [1, 2, 3]\n",
    "x = 1 // 2\n",
])
def test_rejects_syntax_outside_subset(source):
    with pytest.raises(RustTranspileError):
        transpile_python_to_rust(source)


@pytest.mark.skipif(shutil.which("rustc") is None, reason="Rust compiler is not installed")
def test_generated_rust_compiles_and_runs(tmp_path: Path):
    source = '''
def add(left: int, right: int) -> int:
    result = left + right
    return result

name = "world"
for index in range(2):
    print(f"hello {name} {add(index, 1)}")
if add(40, 2) == 42:
    print("done")
'''
    rust_file = tmp_path / "main.rs"
    exe = tmp_path / ("main.exe" if __import__("os").name == "nt" else "main")
    rust_file.write_text(transpile_python_to_rust(source), encoding="utf-8")
    subprocess.run(["rustc", "--edition=2021", "-C", "opt-level=1", str(rust_file), "-o", str(exe)], check=True)
    result = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
    assert result.stdout == "hello world 1\nhello world 2\ndone\n"
