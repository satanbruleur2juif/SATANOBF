# Contributing to SATANOBF

Thanks for considering a contribution.

## Development setup

```bash
git clone https://github.com/satanbruleur2juif/SATANOBF.git
cd SATANOBF
python -m pip install -e ".[dev]"
```

## Before opening a pull request

1. Add or update tests for behavior changes.
2. Run `python -m pytest`.
3. Run `satanobf check` against relevant example files.
4. Update the README or changelog when user-visible behavior changes.
5. Keep changes focused and explain any known compatibility limits.

## Safety and correctness principles

- Prefer an explicit warning over a transformation whose behavior is uncertain.
- Never claim that obfuscation is unbreakable.
- Do not add hidden network activity, credential collection, anti-debugging, or destructive behavior.
- Do not copy code from third-party obfuscators without checking its license and preserving required notices.
- Keep generated source valid on every Python version claimed by the project.

## Code style

Use type hints for public APIs, descriptive names, and small functions. The package runtime should remain dependency-free unless a dependency is justified and documented.
