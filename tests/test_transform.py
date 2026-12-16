import sys

import pytest

from satanobf import ObfuscationOptions, obfuscate_source


def execute(source):
    scope = {}
    exec(compile(source, "<test>", "exec"), scope)
    return scope


def test_local_rename_preserves_behavior():
    source = "def calc(a, b):\n    temp = a + b\n    answer = temp * 2\n    return answer\nVALUE = calc(3, 4)\n"
    result = obfuscate_source(source)
    assert "temp" not in result.code
    assert execute(result.code)["VALUE"] == 14
    assert result.mapping


def test_strings_decode_at_runtime():
    source = "MESSAGE = 'hello world'\nVALUE = len(MESSAGE)\n"
    result = obfuscate_source(source, options=ObfuscationOptions(encode_strings=True))
    assert "hello world" not in result.code
    scope = execute(result.code)
    assert scope["MESSAGE"] == "hello world"
    assert scope["VALUE"] == 11


def test_numbers_decode_at_runtime_with_three_rounds():
    source = "VALUE = (123456 * 7) - 9\n"
    result = obfuscate_source(source, options=ObfuscationOptions(encode_numbers=True, encoding_rounds=3))
    assert "123456" not in result.code
    assert execute(result.code)["VALUE"] == (123456 * 7) - 9


def test_strings_and_numbers_together():
    source = "TEXT = 'alpha'\nCOUNT = 42\nRESULT = TEXT * COUNT\n"
    result = obfuscate_source(source, options=ObfuscationOptions(encode_strings=True, encode_numbers=True, encoding_rounds=2))
    scope = execute(result.code)
    assert scope["RESULT"] == "alpha" * 42


def test_docstrings_and_fstrings_are_preserved():
    source = '"module docs"\ndef greet(name):\n    "function docs"\n    return f"hello {name}!"\nVALUE = greet("world")\n'
    result = obfuscate_source(source, options=ObfuscationOptions(encode_strings=True, encode_numbers=True))
    scope = execute(result.code)
    assert scope["__doc__"] == "module docs"
    assert scope["greet"].__doc__ == "function docs"
    assert scope["VALUE"] == "hello world!"


def test_future_annotations_skip_string_encoding_but_compile():
    source = "from __future__ import annotations\ndef f(value: 'Thing') -> 'Thing':\n    return value\n"
    result = obfuscate_source(source, options=ObfuscationOptions(encode_strings=True, encode_numbers=True))
    assert "String encoding was skipped" in " ".join(result.warnings)
    compile(result.code, "<future-test>", "exec")


@pytest.mark.skipif(sys.version_info < (3, 10), reason="match/case syntax requires Python 3.10+")
def test_match_pattern_is_not_rewritten():
    source = "def f(x):\n    match x:\n        case 7:\n            return 'seven'\n        case _:\n            return 'other'\nVALUE=f(7)\n"
    result = obfuscate_source(source, options=ObfuscationOptions(encode_strings=True, encode_numbers=True))
    assert execute(result.code)["VALUE"] == "seven"


def test_invalid_source_raises_parse_error():
    from satanobf.exceptions import SourceParseError
    try:
        obfuscate_source("def broken(:\n pass\n")
    except SourceParseError:
        return
    raise AssertionError("Expected SourceParseError")


def test_integer_encoding_preserves_future_annotations():
    source = (
        "from __future__ import annotations\n"
        "from typing import Literal\n"
        "VALUE: Literal[17] = 123\n"
        "def get_value(item: Literal[23]) -> int: return item\n"
    )
    result = obfuscate_source(source, options=ObfuscationOptions(encode_numbers=True))
    scope = execute(result.code)
    assert scope["VALUE"] == 123
    assert scope["__annotations__"] == {"VALUE": "Literal[17]"}
    assert scope["get_value"].__annotations__ == {"item": "Literal[23]", "return": "int"}


def test_negative_zero_and_large_integer_values_survive_encoding():
    source = "NEGATIVE = -91\nZERO = 0\nLARGE = 2 ** 80 + 7\n"
    result = obfuscate_source(
        source, options=ObfuscationOptions(encode_numbers=True, encoding_rounds=3)
    )
    scope = execute(result.code)
    assert scope["NEGATIVE"] == -91
    assert scope["ZERO"] == 0
    assert scope["LARGE"] == 2 ** 80 + 7



def test_bytes_literals_decode_at_runtime():
    source = "PAYLOAD = b'\\x00\\xffprivate-bytes'\n"
    result = obfuscate_source(source, options=ObfuscationOptions(encode_bytes=True))
    assert "private-bytes" not in result.code
    assert execute(result.code)["PAYLOAD"] == bytes((0, 255)) + b"private-bytes"


def test_float_literals_decode_without_precision_loss():
    source = "VALUE = 0.1\nNEGATIVE_ZERO = -0.0\n"
    result = obfuscate_source(
        source,
        options=ObfuscationOptions(encode_floats=True, use_runtime=False, encoding_rounds=3),
    )
    scope = execute(result.code)
    assert scope["VALUE"].hex() == 0.1.hex()
    assert scope["NEGATIVE_ZERO"].hex() == (-0.0).hex()


def test_additional_literals_use_portable_runtime(monkeypatch):
    from satanobf import runtime

    monkeypatch.setitem(sys.modules, "satanobf_runtime", runtime)
    source = "RAW = b'abc'\nVALUE = 1.25\n"
    result = obfuscate_source(
        source,
        options=ObfuscationOptions(encode_bytes=True, encode_floats=True, use_runtime=True),
    )
    scope = execute(result.code)
    assert scope["RAW"] == b"abc"
    assert scope["VALUE"] == 1.25


def test_future_annotations_preserve_bytes_and_float_annotation_constants():
    source = (
        "from __future__ import annotations\n"
        "def parse(value: b'payload' = 1.5):\n"
        "    return value\n"
    )
    result = obfuscate_source(
        source,
        options=ObfuscationOptions(encode_bytes=True, encode_floats=True),
    )
    scope = execute(result.code)
    assert scope["parse"].__annotations__["value"] == "b'payload'"
    assert scope["parse"]() == 1.5



def test_control_flow_inversion_preserves_if_and_conditional_expression_behavior():
    source = """
events = []
def predicate(value):
    events.append(value)
    return value
def choose(value):
    if predicate(value):
        result = "yes"
    else:
        result = "no"
    return result
RESULT_TRUE = choose(True)
RESULT_FALSE = choose(False)
EXPRESSION = "left" if predicate(True) else "right"
"""
    result = obfuscate_source(source, options=ObfuscationOptions(control_flow=True))
    scope = execute(result.code)
    assert "if not " in result.code
    assert scope["RESULT_TRUE"] == "yes"
    assert scope["RESULT_FALSE"] == "no"
    assert scope["EXPRESSION"] == "left"
    assert scope["events"] == [True, False, True]



def test_strong_xor_literals_are_cached_and_self_contained():
    source = (
        "MESSAGE = 'strong xor literal'\n"
        "NUMBER = 987654321\n"
        "DATA = b'private-bytes\\x00\\xff'\n"
        "RATIO = 0.125\n"
        "def repeat():\n"
        "    for _ in range(20):\n"
        "        len('cached loop literal')\n"
        "repeat()\n"
    )
    result = obfuscate_source(
        source,
        options=ObfuscationOptions(
            encode_strings=True,
            encode_numbers=True,
            encode_bytes=True,
            encode_floats=True,
            strong_xor=True,
            use_runtime=False,
            encoding_rounds=3,
        ),
    )
    assert "strong xor literal" not in result.code
    assert "private-bytes" not in result.code
    assert "SATANOBF-XOR-V2" in result.code
    assert "satanobf_runtime" not in result.code
    scope = execute(result.code)
    assert scope["MESSAGE"] == "strong xor literal"
    assert scope["NUMBER"] == 987654321
    assert scope["DATA"] == b"private-bytes\x00\xff"
    assert scope["RATIO"].hex() == (0.125).hex()
    text_decoder = next(value for name, value in scope.items() if name.startswith("_sb_text"))
    assert text_decoder.cache_info().hits >= 19


def test_compact_literal_encoding_controls_size_growth_and_shadowed_bytes():
    payload = b"A" * (64 * 1024)
    source = "bytes = 'shadowed built-in'\\nDATA = " + repr(payload) + "\\n"
    result = obfuscate_source(
        source,
        options=ObfuscationOptions(
            encode_bytes=True,
            strong_xor=True,
            use_runtime=False,
        ),
    )
    source_size = len(source.encode("utf-8"))
    output_size = len(result.code.encode("utf-8"))

    assert ".bytes.fromhex(" in result.code
    assert output_size < source_size * 2.5
    assert execute(result.code)["DATA"] == payload
