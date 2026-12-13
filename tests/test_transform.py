from __future__ import annotations

import ast

from satanobf import ObfuscationOptions, obfuscate_source


def run_code(source: str):
    namespace = {}
    exec(compile(source, "<test>", "exec"), namespace)
    return namespace


def test_local_variable_renaming_preserves_behavior():
    source = (
        "def calculate(left, right):\n"
        "    temporary = left + right\n"
        "    result = temporary * 2\n"
        "    return result\n"
        "VALUE = calculate(3, 4)\n"
    )
    result = obfuscate_source(source)
    assert "temporary" not in result.code
    assert "result" not in result.code
    assert run_code(result.code)["VALUE"] == 14
    assert result.mapping


def test_nested_function_can_reference_renamed_closure_variable():
    source = (
        "def build():\n"
        "    secret_value = 40\n"
        "    def add_two():\n"
        "        return secret_value + 2\n"
        "    return add_two()\n"
        "VALUE = build()\n"
    )
    result = obfuscate_source(source)
    assert "secret_value" not in result.code
    assert run_code(result.code)["VALUE"] == 42


def test_shadowed_nested_local_is_renamed_in_its_own_scope():
    source = (
        "def outer():\n"
        "    value = 10\n"
        "    def inner():\n"
        "        value = 3\n"
        "        return value\n"
        "    return inner() + value\n"
        "VALUE = outer()\n"
    )
    result = obfuscate_source(source)
    assert run_code(result.code)["VALUE"] == 13


def test_exception_alias_is_renamed():
    source = (
        "def get_message():\n"
        "    try:\n"
        "        raise ValueError('bad input')\n"
        "    except ValueError as error:\n"
        "        return str(error)\n"
        "VALUE = get_message()\n"
    )
    result = obfuscate_source(source)
    assert "error" not in result.code
    assert run_code(result.code)["VALUE"] == "bad input"


def test_global_name_is_not_renamed():
    source = (
        "counter = 0\n"
        "def increment():\n"
        "    global counter\n"
        "    counter += 1\n"
        "    local_value = counter\n"
        "    return local_value\n"
        "VALUE = increment()\n"
    )
    result = obfuscate_source(source)
    assert "counter" in result.code
    assert run_code(result.code)["VALUE"] == 1


def test_dynamic_scope_access_disables_local_renaming():
    source = (
        "def inspect_values():\n"
        "    secret = 7\n"
        "    return locals()['secret']\n"
        "VALUE = inspect_values()\n"
    )
    result = obfuscate_source(source)
    assert "secret" in result.code
    assert result.warnings
    assert run_code(result.code)["VALUE"] == 7


def test_comprehension_disables_local_renaming_safely():
    source = (
        "def make_values():\n"
        "    item = 5\n"
        "    values = [item + offset for offset in range(3)]\n"
        "    return values\n"
        "VALUE = make_values()\n"
    )
    result = obfuscate_source(source)
    assert result.warnings
    assert run_code(result.code)["VALUE"] == [5, 6, 7]


def test_string_transform_keeps_docstrings_and_runtime_values():
    source = (
        '"""Module documentation."""\n'
        "def greet():\n"
        '    """Function documentation."""\n'
        "    message = 'héllo\\nworld'\n"
        "    return message\n"
        "VALUE = greet()\n"
        "DOC = greet.__doc__\n"
    )
    result = obfuscate_source(source, options=ObfuscationOptions(encode_strings=True))
    namespace = run_code(result.code)
    assert namespace["VALUE"] == "héllo\nworld"
    assert namespace["DOC"] == "Function documentation."
    assert namespace["__doc__"] == "Module documentation."
    assert "_sb_decode_" in result.code


def test_string_transform_skips_future_annotations():
    source = (
        "from __future__ import annotations\n"
        "def greet():\n"
        "    message = 'hello'\n"
        "    return message\n"
        "VALUE = greet()\n"
    )
    result = obfuscate_source(source, options=ObfuscationOptions(encode_strings=True))
    assert "String transformation was skipped" in " ".join(result.warnings)
    assert run_code(result.code)["VALUE"] == "hello"


def test_pattern_match_literals_are_not_rewritten():
    source = (
        "def classify(value):\n"
        "    match value:\n"
        "        case 'hello':\n"
        "            return 'matched'\n"
        "        case _:\n"
        "            return 'other'\n"
        "VALUE = classify('hello')\n"
    )
    result = obfuscate_source(source, options=ObfuscationOptions(encode_strings=True))
    assert run_code(result.code)["VALUE"] == "matched"


def test_shebang_is_preserved_and_output_parses():
    source = "#!/usr/bin/env python3\nVALUE = 1\n"
    result = obfuscate_source(source)
    assert result.code.startswith("#!/usr/bin/env python3\n")
    ast.parse(result.code)



def test_string_transform_keeps_fstring_segments_valid():
    source = (
        "def greet(name):\n"
        "    message = f'Hello, {name}!'\n"
        "    return message\n"
        "VALUE = greet('world')\n"
    )
    result = obfuscate_source(source, options=ObfuscationOptions(encode_strings=True))
    assert run_code(result.code)["VALUE"] == "Hello, world!"


def test_local_import_alias_is_preserved():
    source = (
        "def calculate():\n"
        "    import math as module_math\n"
        "    local_value = module_math.sqrt(81)\n"
        "    return local_value\n"
        "VALUE = calculate()\n"
    )
    result = obfuscate_source(source)
    assert "module_math" in result.code
    assert run_code(result.code)["VALUE"] == 9


def test_invalid_python_raises_clear_exception():
    from satanobf.exceptions import SourceParseError

    try:
        obfuscate_source("def broken(:\n    pass\n")
    except SourceParseError as exc:
        assert "Unable to parse" in str(exc)
    else:
        raise AssertionError("Expected SourceParseError")
