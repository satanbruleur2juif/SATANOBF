# Changelog

All notable changes to SATANOBF are documented in this file.

## [1.0.0] - 2026-12-13

### Added
- Initial installable Python package and `satanobf` command-line interface.
- AST-based source parsing and generated-code validation.
- Conservative local-variable renaming for supported function scopes.
- Optional XOR-based string literal transformation.
- Single-file and recursive directory processing.
- Optional private JSON name mapping.
- Automated tests, examples, and project documentation.

### Notes
- This is the first release. The tool intentionally avoids runtime loaders,
  anti-debugging, machine binding, and claims of unbreakable protection.
- Unsupported scope constructs disable local renaming for the affected file
  rather than risk silently changing program behavior.
