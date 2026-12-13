"""SATANOBF: a conservative AST-based Python source obfuscator."""

from .core import (
    ObfuscationOptions,
    ObfuscationResult,
    copy_project_data,
    obfuscate_file,
    obfuscate_project,
    obfuscate_source,
    write_mapping,
)
from .version import __version__

__all__ = [
    "__version__",
    "ObfuscationOptions",
    "ObfuscationResult",
    "obfuscate_source",
    "obfuscate_file",
    "obfuscate_project",
    "write_mapping",
    "copy_project_data",
]
