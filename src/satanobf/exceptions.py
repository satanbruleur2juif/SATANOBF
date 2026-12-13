"""Public exception types."""


class SatanObfError(Exception):
    """Base exception for SATANOBF."""


class SourceParseError(SatanObfError):
    """Raised when source code cannot be parsed."""


class OutputValidationError(SatanObfError):
    """Raised when generated source does not compile."""


class InputPathError(SatanObfError):
    """Raised when an input path is missing or unsupported."""
