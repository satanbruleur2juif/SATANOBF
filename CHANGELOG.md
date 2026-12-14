# Changelog

## [1.4.0] - 2026-12-14

### Added
- Added opt-in `--rename-private` transformation for underscore-prefixed module functions/classes and private class methods.
- Private function and method arguments are renamed together with supported direct/internal keyword call sites.
- Added a conservative reflection check: dynamic name lookup, `__all__`, or reflective attributes disable private-symbol renaming for that file instead of risking broken behavior.
- Added regression tests for private function/class/method and argument renaming, public-name stability, and reflection fallback.
- Public top-level function/class names remain unchanged to reduce accidental API breakage.
- Kept the standard output as a regular `.py` file and preserved the existing Python/native/VM runtime choices.

### Compatibility notes
- Private symbol renaming is opt-in and intended for internal/private APIs. Do not rely on underscore-prefixed names from other modules after obfuscation.
- Private method calls through `self`, `cls`, and the defining class are supported; indirect aliases and dynamic attribute access are not.
- Obfuscation remains reversible with sufficient effort; this release does not add cryptographic secrecy, Themida integration, signed licensing, expiry enforcement, or machine-locking.

## [1.3.1] - 2026-12-14

### Security and runtime hardening
- Replaced the separate payload/seed/digest arguments with a versioned binary bootstrap container and a single `__satanobf__(__name__, __file__, blob)` native entrypoint.
- Added nonce-separated, domain-separated BLAKE2s stream derivation with a per-payload random seed and a 64-bit block counter.
- Added keyed BLAKE2s payload-integrity tags and a SHA-256 digest of the unpacked marshalled code object.
- The generated loader verifies the exact companion native-runtime file against its build-time SHA-256 before loading it.
- VM runtime reuse now requires a matching SHA-256 sidecar; unverified existing binaries are rebuilt from packaged C source instead of silently trusted.
- Bounded compressed input and decompressed output sizes; reject truncated streams, trailing bytes, unsupported flags, invalid headers, and malformed payloads.
- Compile VM payloads with a neutral `<satanobf>` filename to avoid embedding the machine's original source path.

### Build and CI
- Added runtime checksum sidecars to Windows runtime artifacts and published a `SHA256SUMS.txt` manifest with each GitHub Release.
- Pinned GitHub Actions dependencies to full commit SHAs and upgraded the release action to v3.
- Added regression coverage for bootstrap execution, payload tampering, runtime-file tampering, checksum sidecars, and non-XOR/non-compressed mode.

### Limitations
- The key material and verification data are distributed with the client-side payload. This is stronger packaging and tamper evidence, not cryptographic secrecy or a signature that an attacker cannot replace.
- The VM mode still executes marshalled code objects using CPython's VM and remains specific to the target CPython version and platform.
- The native runtime is not a custom Python interpreter and does not make distributed Python code impossible to recover.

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
- The optional native extension now performs validated byte-wise XOR against a same-length derived mask.

### Notes
- The generated per-literal seed is stored in the output source; this is obfuscation, not cryptographic confidentiality.
- The native extension remains a decoder primitive, not a Python VM or native compiler for user functions.

## [1.2.5] - 2026-12-13

### Added
- Small runtime facade copied alongside obfuscated scripts.
- Optional C extension `_satanobf_runtime`, compiled as .pyd on Windows and .so on Linux/macOS.
- `--runtime python|native|none` option and `build-runtime` command.
- Conservative built-in aliasing at levels 4 and 5 (print may become v1, len may become v2).
- Built-in alias collision and shadow checks.
- Native runtime build workflow for Windows Python versions.

### Changed
- String and integer literal transformations can call the separate runtime instead of embedding decoder helpers in every source file.
- The portable runtime has a Python fallback.
- Runtime files and C source are included in source and wheel distributions.

### Compatibility and limitations
- Native .pyd files are interpreter-ABI and platform specific and must be built for the target Python installation.
- The extension accelerates literal decoding; it is not a full Python bytecode virtual machine.
- Built-in aliases are skipped for names that are shadowed anywhere in the source module.
- The .pyc output remains ordinary Python bytecode.
