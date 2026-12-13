# SATANOBF

**SATANOBF** is an experimental Python source-code obfuscation toolkit designed to become both a reusable Python library and a command-line tool.

Its goal is to make Python source code harder to read and casually reverse-engineer while preserving the program's intended behavior as reliably as possible.

> [!WARNING]
> SATANOBF is in early development. Its API, command-line interface, transformations, and supported Python versions are not finalized. This project is not ready for production use.

## Project goals

- **Reusable package** — provide a library that can be integrated into Python projects.
- **Command-line interface** — make common obfuscation tasks accessible from the terminal.
- **Modular transformations** — organize obfuscation into independent, configurable stages.
- **Syntax-aware processing** — analyze Python code structurally instead of relying only on text replacement.
- **Behavior preservation** — prioritize transformations that maintain the original program's behavior.
- **Validation and testing** — check transformed output with automated tests and regression cases.

These are development goals, not a claim that the features are already implemented.

## Planned features

| Feature | Status |
| --- | --- |
| Python package (`satanobf`) | Planned |
| Command-line interface (`satanobf`) | Planned |
| Python source analysis | Planned |
| Configurable obfuscation transformations | Planned |
| Output validation mode | Planned |
| Compatibility and regression tests | Planned |
| Public API documentation | Planned |

## Installation

SATANOBF is not currently published on PyPI, so there is no official installation command yet.

The intended command, once a release is published, is:

```bash
python -m pip install satanobf
```

This command is shown for reference only and will not work until the package is published.

## Usage

The Python API and CLI syntax are still under development. Working examples will be added after the interfaces have been implemented and tested.

## Compatibility

Supported Python versions and platforms have not yet been determined. Compatibility information will be documented after the test suite is established.

## Design principles

1. **Reliability:** transformed code must be tested before it is considered valid.
2. **Modularity:** each transformation should be independently configurable and testable.
3. **Transparency:** known limitations and compatibility issues should be documented.
4. **Maintainability:** the implementation should remain understandable to contributors.

## Limitations and security

Obfuscation is not encryption and cannot guarantee that a program is impossible to inspect, analyze, or reconstruct. A determined analyst may still study distributed software, including its runtime behavior.

Only use SATANOBF on code that you own or are authorized to modify and distribute. Keep an unobfuscated backup of your source files, and test transformed programs in an appropriate environment before using them.

## Development

Contribution guidelines, development setup instructions, and test commands will be documented when the repository structure and development environment have been established.

## License

SATANOBF is distributed under the MIT License. See [LICENSE](LICENSE) for details.
