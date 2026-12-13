# Changelog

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
