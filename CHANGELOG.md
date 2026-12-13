# Changelog

## [1.1.0] - 2026-12-13

### Added
- Five selectable obfuscation levels (--level 1 through --level 5).
- Runtime XOR encoding for string literals at level 2 and above.
- Runtime XOR decoding of integer literals at level 3 and above.
- Two- and three-round encoding presets for levels 4 and 5.
- Optional ordinary .pyc compilation with --pyc.
- Expanded CLI information and output reporting.
- Regression tests for every new transformation family.

### Changed
- Default CLI level is now 3 so a normal invocation performs more than local-name renaming.
- Warnings now state when local renaming is skipped for safety.
- Integer encoding preserves annotation constants when future annotations are enabled.
- The package public API continues to export copy_project_data.

### Notes
- .pyc is not a strong obfuscation or encryption format.
- XOR rounds are not cryptographic encryption and the decoder remains visible.
- A general-purpose custom Python VM runtime is not included.
- 19 automated tests pass on the development interpreter.
