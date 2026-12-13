# SATANOBF 1.3.0

SATANOBF is an AST-based Python obfuscator with optional native runtime modes. It is an independent project and does not bundle or copy PyArmor code.

## Install

~~~powershell
python -m pip install --upgrade "git+https://github.com/satanbruleur2juif/SATANOBF.git"
~~~

## Standard source obfuscation

~~~powershell
satanobf obfuscate .\main.py --level 5 --runtime native -o .\dist
~~~

This keeps the output as Python source and ships `satanobf_runtime.py` plus the optional native literal-decoder extension `_satanobf_runtime...`. The portable mode does not need a C compiler:

~~~powershell
satanobf obfuscate .\main.py --level 5 --runtime python -o .\dist
~~~

## Native VM mode

VM mode keeps the output file as `.py`. The output is a small Python loader containing a byte-oriented payload; the companion `_satanobf_vm...` extension verifies, decodes, unpacks and hands the marshalled code object to CPython's native virtual machine.

~~~powershell
satanobf obfuscate .\SATANMAGIC.py --level 5 --runtime vm --xor --pack zlib --anti-tamper -o .\dist
~~~

Expected output:

- `dist\SATANMAGIC.py` — Python loader, not an EXE or a renamed `.pyd`.
- `dist\_satanobf_vm.cp314-win_amd64.pyd` — native runtime for the active Python 3.14 x64 installation (the exact filename varies).
- No separate Python runtime helper is required in VM mode.

The VM payload uses a base-256 byte container: the generated loader stores integer byte values from 0 to 255, not Base64 text. `--xor` enables a per-build BLAKE2s-derived XOR stream. `--no-xor` disables it. `--pack zlib` compresses the marshalled code object before masking; `--pack none` disables compression. `--anti-tamper` embeds and checks a SHA-256 digest; `--no-anti-tamper` disables that integrity check.

The VM mode currently targets one `.py` file per invocation. It uses CPython's own VM, not a custom interpreter implementing all Python semantics. Marshalled code objects are Python-version-specific and can still be reverse-engineered by someone determined. The SHA-256 value is embedded in the loader, so this check detects accidental or unsophisticated payload changes; it is not a digital signature or a guarantee against a determined attacker.

On Windows, building the native extension locally requires a compatible Microsoft C++ Build Tools installation. The resulting `.pyd` is tied to the Python version, architecture and platform used to build it. You can also download prebuilt runtime artifacts from the GitHub Actions workflow for supported Python versions. Extract the matching `_satanobf_vm...` file into the output directory before running VM mode; SATANOBF reuses it when its ABI matches the active interpreter, so no local C compiler is needed.

To build runtime modules explicitly:

~~~powershell
satanobf build-runtime --kind vm -o .\runtime
satanobf build-runtime --kind native -o .\runtime
satanobf build-runtime --kind both -o .\runtime
~~~

## Levels

| Level | Enabled passes |
|---|---|
| 1 | Conservative function-local renaming |
| 2 | Level 1 + string literal masking |
| 3 | Level 2 + integer literal masking |
| 4 | Level 3 + two seed-derivation rounds + safe built-in aliases |
| 5 | Level 3 + three seed-derivation rounds + safe built-in aliases |

Levels 4 and 5 can rewrite unshadowed built-in references to generated aliases (for example, `print` may become `v1`). Alias names are chosen to avoid collisions. If a built-in is shadowed in the module, SATANOBF conservatively leaves it unchanged.

## Other options

~~~powershell
satanobf obfuscate --help
satanobf info
satanobf check .\dist
~~~

- `--runtime none` keeps literal decoder helpers inline.
- `--pyc` additionally creates ordinary Python bytecode in `__pycache__`; it is not an extra security layer.
- `--map-file private-map.json` writes the reverse-name map. Keep it private.
- `--copy-data` copies non-Python project data files, excluding common secret files.

## Development and tests

~~~powershell
python -m pip install -e ".[dev]"
python -m pytest
~~~

The tests cover AST transformations, runtime decoding, native extension builds, VM payload execution and integrity-check failures.

## Limitations and responsible use

Obfuscation raises the effort required for casual inspection; it is not encryption and cannot make client-side code impossible to recover. Do not use anti-tamper checks to conceal harmful behavior or interfere with a user's system. Keep clean source backups and test each build with its exact target Python interpreter. Use SATANOBF only on code you own or are authorized to modify and distribute.

## License

MIT. See LICENSE.
