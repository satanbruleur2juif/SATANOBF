# SATANOBF 1.4.0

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

## Native VM bootstrap

VM mode keeps the output file as `.py`. The loader uses a compact bootstrap pattern inspired by native-runtime protectors: it checks the exact companion runtime and then makes one call to `__satanobf__(__name__, __file__, blob)`.

~~~powershell
satanobf obfuscate .\main.py --level 5 --runtime vm --xor --pack zlib --anti-tamper -o .\dist
~~~

Expected output:

- `dist\main.py` — Python bootstrap with a binary byte-array payload.
- `dist\_satanobf_vm.cp314-win_amd64.pyd` — native runtime for the active Python 3.14 x64 installation (the exact filename varies).
- `dist\_satanobf_vm.cp314-win_amd64.pyd.sha256` — checksum sidecar for runtime reuse.

The bootstrap stores a versioned binary container with a magic value, flags, a random nonce, per-payload seed, integrity metadata, and the packed payload. It does not use Base64. The XOR stream uses domain-separated BLAKE2s derivation, a nonce, and a 64-bit block counter. Zlib compression happens before the XOR transform.

The runtime enforces a 64 MiB packed-payload limit and a 128 MiB unpacked-payload limit. It rejects malformed headers, unsupported flags, truncated compressed streams, trailing compressed data, invalid integrity tags, and mismatched SHA-256 digests. The generated bootstrap also hashes the exact adjacent .pyd before loading it. If a previously present runtime has no valid sidecar, SATANOBF does not silently reuse it: it rebuilds the extension from packaged C source. On Windows this needs compatible Microsoft C++ Build Tools.

You can download the `.pyd` and matching `.pyd.sha256` assets from the GitHub Release. Keep them together and extract both beside the generated loader before running it.

~~~powershell
satanobf build-runtime --kind vm -o .\runtime
satanobf build-runtime --kind native -o .\runtime
satanobf build-runtime --kind both -o .\runtime
~~~

The binary format is experimental and tied to CPython's `marshal` format. The extension delegates the code object to CPython's own VM; it is not a new Python interpreter. The seed and integrity metadata ship in the loader, so a determined analyst can recover the payload and recompute local checks. The SHA-256 values and BLAKE2s tag provide integrity/tamper evidence against accidental or unsophisticated changes, not a cryptographic guarantee against an attacker who can modify both the loader and runtime.

## Levels

| Level | Enabled passes |
|---|---|
| 1 | Conservative function-local renaming |
| 2 | Level 1 + string literal masking |
| 3 | Level 2 + integer literal masking |
| 4 | Level 3 + two seed-derivation rounds + safe built-in aliases |
| 5 | Level 3 + three seed-derivation rounds + safe built-in aliases |

Levels 4 and 5 can rewrite unshadowed built-in references to generated aliases (for example, `print` may become `v1`). Alias names are chosen to avoid collisions. If a built-in is shadowed in the module, SATANOBF conservatively leaves it unchanged.

## Private API renaming

For internal code that is not imported by outside modules, enable the optional private-symbol pass:

~~~powershell
satanobf obfuscate .\main.py --level 5 --rename-private -o .\dist
~~~

It renames underscore-prefixed top-level functions/classes, supported underscore-prefixed class methods, and their arguments. Internal direct calls and supported `self`/`cls`/class attribute calls are rewritten too. Public top-level names are deliberately kept stable. When the file uses dynamic lookup or reflection (such as `getattr`, `globals`, `locals`, `__all__`, or reflective attributes), this pass is skipped with a warning instead of guessing. Treat underscore-prefixed APIs as private and do not import them from other modules after obfuscation.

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

The tests cover AST transformations, runtime decoding, native extension builds, VM payload execution, integrity failures, runtime-file verification, and checksum sidecars.

## Limitations and responsible use

Obfuscation raises the effort required for casual inspection; it is not encryption and cannot make client-side code impossible to recover. Do not use anti-tamper checks to conceal harmful behavior or interfere with a user's system. Keep clean source backups and test each build with its exact target Python interpreter. Use SATANOBF only on code you own or are authorized to modify and distribute.

## License

MIT. See LICENSE.
