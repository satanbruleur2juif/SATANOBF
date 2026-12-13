# SATANOBF Architecture

## Pipeline

```text
Python source
    |
    v
AST parsing
    |
    +--> scope-safety inspection
    |
    +--> conservative local-name planning
    |
    +--> optional string-literal transformation
    |
    v
AST source generation
    |
    v
compile() validation
    |
    v
output .py file(s) + optional private mapping
```

## Design choices

### AST instead of text replacement

Identifier changes are based on Python syntax nodes. This avoids replacing text inside comments, string contents, or unrelated attribute names.

### Conservative scope handling

Function-local renaming can interact with reflection, closures, class bodies, comprehensions, and other language features. SATANOBF disables local renaming when its safety inspector encounters constructs that are not supported by the current scope model.

### Standard source output

The result remains ordinary `.py` source. The optional string helper is emitted into the output only when string transformation is used. Docstrings, pattern constants, and literal text fragments inside f-strings are kept intact. SATANOBF is not required at runtime.

### Private mappings

A mapping file can help developers diagnose production tracebacks, but it contains original names. Treat it as sensitive build metadata and store it separately from distributed artifacts.

## Current limitations

- Public APIs, parameters, class names, imported names, global names, and attributes are not renamed.
- Comments and formatting are not preserved because source is regenerated from the AST.
- Local renaming is intentionally disabled for files containing lambdas, comprehensions, assignment expressions, pattern matching, `nonlocal`, dynamic scope access, frame introspection, or nested classes.
- String transformation changes how literal strings are represented in code, not their runtime values. It is not encryption.
