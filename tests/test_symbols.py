from __future__ import annotations

from satanobf import ObfuscationOptions, obfuscate_source


def run(code: str):
    namespace = {}
    exec(compile(code, "<private-symbol-test>", "exec"), namespace)
    return namespace


def test_private_function_and_keyword_argument_renaming():
    source = (
        "def _calculate(value, factor=2):\n"
        "    intermediate = value * factor\n"
        "    return intermediate\n"
        "RESULT = _calculate(value=7, factor=3)\n"
    )
    result = obfuscate_source(source, options=ObfuscationOptions(rename_private=True))
    assert "_calculate" not in result.code
    assert "value=7" not in result.code
    assert run(result.code)["RESULT"] == 21
    assert "<module-definitions>" in result.mapping
    assert "_calculate.<arguments>" in result.mapping


def test_private_class_method_and_self_call_are_renamed():
    source = (
        "class _Worker:\n"
        "    def __init__(self, value):\n"
        "        self.value = value\n"
        "    def _multiply(self, amount):\n"
        "        return self.value * amount\n"
        "    def run(self):\n"
        "        return self._multiply(amount=6)\n"
        "RESULT = _Worker(7).run()\n"
    )
    result = obfuscate_source(source, options=ObfuscationOptions(rename_private=True))
    assert "_Worker" not in result.code
    assert "_multiply" not in result.code
    assert run(result.code)["RESULT"] == 42


def test_public_definitions_remain_stable():
    source = "def calculate(value):\n    return value * 2\nRESULT = calculate(value=5)\n"
    result = obfuscate_source(source, options=ObfuscationOptions(rename_private=True))
    assert "def calculate" in result.code
    assert "calculate(value=5)" in result.code
    assert run(result.code)["RESULT"] == 10


def test_private_renaming_skips_reflection_heavy_file():
    source = (
        "def _internal(value):\n"
        "    return value\n"
        "RESULT = globals()['_internal'](9)\n"
    )
    result = obfuscate_source(source, options=ObfuscationOptions(rename_private=True))
    assert "def _internal" in result.code
    assert any("skipped" in warning for warning in result.warnings)
    assert run(result.code)["RESULT"] == 9

def test_global_in_nested_function_is_not_renamed_with_outer_argument():
    source = (
        "_VALUE = 41\\n"
        "def _outer(_VALUE):\\n"
        "    def read_global():\\n"
        "        global _VALUE\\n"
        "        return _VALUE\\n"
        "    return read_global()\\n"
        "RESULT = _outer(99)\\n"
    )
    result = obfuscate_source(source, options=ObfuscationOptions(rename_private=True))
    assert run(result.code)["RESULT"] == 41
