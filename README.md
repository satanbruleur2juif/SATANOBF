SATANOBF
An experimental Python code obfuscation toolkit.

SATANOBF aims to become a reusable Python library and command-line tool for making Python source code harder to read while preserving program behavior as reliably as possible.
Project status: Early development. Features listed as planned are goals, not features available in a released version. The public API and command-line interface have not been finalized.

Project goals
- Provide a reusable Python package that can be integrated into other projects.
- Offer a straightforward command-line interface.
- Organize obfuscation into independent, configurable stages.
- Preserve program behavior whenever a transformation is compatible with the source code.
- Validate transformed output with automated tests and practical examples.
- Document supported Python versions, limitations, and configuration options.
Planned features
Feature	Status
Python package (satanobf)	Planned
Command-line interface (satanobf)	Planned
Python source analysis	Planned
Configurable obfuscation transformations	Planned
Output validation mode	Planned
Compatibility and regression tests	Planned
Public API documentation	Planned


Installation
SATANOBF is not currently published on PyPI, so there is no official installation command yet.

The intended installation command, once a release is published, is:
python -m pip install satanobf
This command is for reference only and will not work until the package is published.
Usage
The Python API and CLI syntax are still under development. Usage examples will be added once the first working version is available and the interfaces have been finalized.
Compatibility
Supported Python versions have not yet been determined. Compatibility will be documented after the test suite is established. Each Python version advertised as supported should be covered by automated tests.
Design principles
1. Reliability: transformed code must be tested before it is considered valid.
2. Modularity: each transformation should be independently configurable and testable.
3. Transparency: known limitations and compatibility issues should be documented.
4. Maintainability: the implementation should remain understandable to project contributors.
Limitations and security
Obfuscation is not encryption and cannot guarantee that a program is impossible to inspect, analyze, or reconstruct. A determined analyst may still study distributed software, including its behavior at runtime.

Only use SATANOBF on code that you own or are authorized to modify and distribute. Keep an unobfuscated backup of your source files, and test transformed programs in an appropriate environment before using them in production.
Development
Development setup instructions, contribution guidelines, and test commands will be documented when the repository structure and development environment have been established.
License
SATANOBF is distributed under the MIT License. See the LICENSE file for details.
