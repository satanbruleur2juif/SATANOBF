# Changelog

## [1.3.0] - 2026-12-14

### Added
- Experimental `--runtime vm` output mode: keeps a .py loader and ships a native `_satanobf_vm` CPython-VM launcher as .pyd/.so.
- Base-256 byte-array payload container; optional BLAKE2s-derived XOR masking and zlib packing.
- Optional SHA-256 payload integrity check enabled by default in VM mode.
- `build-runtime --kind native|vm|both` command.
- Windows CI builds and uploads both native runtime extensions for Python 3.12, 3.13 and 3.14.

### Compatibility and limitations
- VM mode currently accepts one .py file per invocation.
- The extension delegates marshalled code objects to CPython's own VM; it is not a custom Python interpreter.
- Marshalled code objects are version-specific and can be reverse-engineered.
- The embedded SHA-256 digest detects payload corruption but is not a digital signature against a determined attacker.
- The .py output remains a Python loader; it is not converted into an EXE or a .pyd.

## [1.2.6] - 2026-12-14

### Changed
- Runtime-backed string and integer literals now use per-literal 256-bit seeds, BLAKE2s-derived byte masks, and XOR decoding.
- Levels 4 and 5 perform two and three seed-derivation rounds respectively.
- The generated Python runtime helper is AST-transformed before it is copied to the output directory.
- The optional native extension now performs validated byte-wise XOR against a same-length mask.

### Notes
- The generated per-literal seed is stored in the output source; this is obfuscation, not cryptographic confidentiality.
- The native extension remains a decoder primitive, not a Python VM or native compiler for user functions.

## [1.2.5] - 2026-12-13

### Added
- Small runtime facade copied alongside generated scripts.
- Optional C extension _satanobf_runtime, compiled as .pyd on Windows and .so on Linux/macOS.
- --runtime python|native|none option and build-runtime command.
- Conservative built-in aliasing at levels 4 and 5 (print may become v1, len may become v2).
- Built-in alias collision and shadow checks.
- Native runtime build workflow for Windows Python versions.

### Changed
- String and integer literal transformations can call the separate runtime instead of embedding decoder helpers in every source file.
- Native decoder has a portable Python fallback.
- Runtime files and C source are included in source and wheel distributions.

### Compatibility and limitations
- Native .pyd files are interpreter-ABI and platform specific and must be built for the target Python installation.
- The extension accelerates literal decoding; it is not a full Python bytecode virtual machine.
- Built-in aliases are skipped for names that are shadowed anywhere in the source module.
- The .pyc output remains ordinary Python bytecode.
- 25 automated tests passed on the development interpreter, including a native extension compilation test.
