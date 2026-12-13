# SATANOBF 1.1.0

SATANOBF is an AST-based Python source obfuscator. It applies configurable source transformations and validates the generated Python before writing it.

## Install

From a local checkout of this repository:

~~~powershell
python -m pip install .
~~~

Or install the release wheel downloaded separately:

~~~powershell
python -m pip install .\satanobf-1.1.0-py3-none-any.whl
~~~

## Usage

~~~powershell
satanobf --version
satanobf info
satanobf obfuscate .\SATANMAGIC.py --level 5 -o .\dist
~~~

Use the obfuscate --help command to see all options. The default level is 3.

## Levels

| Level | Transformations |
|---|---|
| 1 | Conservative function-local name renaming |
| 2 | Level 1 + runtime XOR string decoding |
| 3 | Level 2 + runtime XOR integer decoding |
| 4 | Level 3 + two XOR rounds per encoded literal |
| 5 | Level 3 + three XOR rounds per encoded literal |

Repeated XOR rounds are additional representation layers, not cryptographic encryption. The decoder helpers and key values are part of the output and can be inspected.

Useful options:

- --no-rename-locals disables only local-name rewriting.
- --strings and --numbers enable the corresponding passes independently of the selected level.
- --map-file private-map.json writes a private reverse-name mapping. Do not distribute that file.
- --pyc also creates ordinary Python bytecode in __pycache__. A .pyc file is not a secure container or a protection guarantee.
- --copy-data copies non-Python project data files, excluding common secret files.

## Scope and limitations

- SATANOBF does not encrypt a program or guarantee that its logic cannot be reconstructed.
- Literal encoding preserves runtime values but adds visible runtime decoder helpers.
- Local renaming is deliberately skipped when constructs such as eval, exec, locals, globals, comprehensions, lambdas, nonlocal, pattern matching, or frame introspection make safe rewriting uncertain.
- Function parameters, public module names, class attributes, and imported names are not renamed because doing so can break callers and reflection.
- Comments and formatting are not preserved because the source is regenerated from the AST.
- A custom virtual-machine runtime is not included in 1.1.0. Correctly virtualizing general Python semantics is a separate, compatibility-heavy compiler project.

Use this software only on code you own or are authorized to modify. Keep a clean backup and test generated output in the target Python version.

## Development

~~~powershell
python -m pip install -e ".[dev]"
python -m pytest
~~~

## License

SATANOBF is distributed under the MIT License. See LICENSE.
