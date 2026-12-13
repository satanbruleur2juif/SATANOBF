# SATANOBF 1.2.6

SATANOBF is an AST-based Python source obfuscator with configurable transformations and an optional native runtime decoder. It is an independent project: it does not bundle or copy PyArmor code.

## Install

From the GitHub repository:

~~~powershell
python -m pip install --upgrade "git+https://github.com/satanbruleur2juif/SATANOBF.git"
~~~

## Quick start

Obfuscate one script with the strongest current preset and a native runtime build:

~~~powershell
satanobf obfuscate .\main.py --level 5 --runtime native -o .\dist
~~~

The output folder contains the transformed .py file, an AST-obfuscated satanobf_runtime.py helper, and a platform-specific native extension such as _satanobf_runtime.cp314-win_amd64.pyd when the native build succeeds.

To use the portable Python fallback without a C compiler:

~~~powershell
satanobf obfuscate .\main.py --level 5 --runtime python -o .\dist
~~~

To build just the native runtime for the active Python interpreter:

~~~powershell
satanobf build-runtime -o .\dist
~~~

On Windows, native compilation requires a compatible Microsoft C++ Build Tools installation. The .pyd is tied to the Python version, architecture, and platform that built it. It is not a universal binary.

## Levels

| Level | Enabled passes |
|---|---|
| 1 | Conservative function-local renaming |
| 2 | Level 1 + per-literal BLAKE2s-derived XOR stream for strings |
| 3 | Level 2 + the same runtime encoding for integer literals |
| 4 | Level 3 + two seed-derivation rounds + safe built-in aliases (print -> v1, etc.) |
| 5 | Level 3 + three seed-derivation rounds + safe built-in aliases |

The integer and string values are decoded at runtime. The generated runtime helper is itself AST-transformed (local renaming and inline literal transforms). The optional native extension performs the final byte-wise XOR; the portable runtime has a Python fallback.

## Built-in aliases

Levels 4 and 5 can rewrite unshadowed built-in references to generated aliases (print can become v1, len can become v2). Aliases are allocated around names already present in the file. If a built-in name is bound anywhere in the module (for example a local variable called print), SATANOBF conservatively leaves that built-in name untouched throughout the file. Attribute names such as obj.print, strings, comments, and keyword labels are not rewritten.

Use --no-rename-builtins to disable these aliases or --rename-builtins to enable them below level 4.

## Runtime layout

The generated source imports satanobf_runtime.py. SATANOBF obfuscates that helper before placing it beside the transformed script. The helper uses _satanobf_runtime, a native CPython extension, when it is present; otherwise it falls back to Python decoding. --runtime native compiles the C source included with SATANOBF into a .pyd on Windows (or .so on Linux/macOS) for the active interpreter.

This is deliberately a small native decoder runtime, not a complete Python virtual machine. SATANOBF 1.2.6 does not claim to encrypt all Python bytecode, virtualize arbitrary functions, or make code impossible to reverse engineer. The .pyc option is ordinary Python bytecode and is not a protection guarantee.

## Other options

~~~
satanobf obfuscate --help
satanobf info
satanobf check .\dist
~~~

- --runtime none keeps decoder helpers inline and does not copy a runtime module.
- --pyc also emits ordinary version-specific .pyc files.
- --map-file private-map.json stores original local names for debugging. Keep this file private.
- --copy-data copies non-Python project data files, excluding common secret files.

## Development and tests

~~~
python -m pip install -e ".[dev]"
python -m pytest
~~~

The test suite covers scope-safe renaming, built-in aliases, literal runtime decoding, CLI runtime obfuscation, and native extension compilation on supported build environments.

## Limitations and safety

Obfuscation is a barrier to casual inspection, not encryption. Per-literal seeds are present in generated source, so BLAKE2s-derived XOR masks do not provide cryptographic secrecy. A determined analyst can inspect the output, the runtime, and program behavior. Keep the clean source and test every generated build with the target Python interpreter. Use this software only on code you own or are authorized to modify and distribute.

## License

MIT. See LICENSE.
