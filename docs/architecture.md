# SATANOBF Architecture

## Pipeline

~~~text
Python source
    |
    v
AST parsing and syntax validation
    |
    +--> scope-safety inspection
    |
    +--> conservative function-local renaming
    |
    +--> optional runtime XOR string encoding
    |
    +--> optional runtime XOR integer encoding
    |
    v
AST source generation
    |
    v
compile() validation
    |
    v
output .py file(s), optional .pyc, optional private mapping
~~~

## Transformation levels

| Level | Enabled passes |
|---|---|
| 1 | Conservative function-local renaming |
| 2 | Level 1 + string literal encoding |
| 3 | Level 2 + integer literal encoding |
| 4 | Level 3 + two XOR rounds per encoded literal |
| 5 | Level 3 + three XOR rounds per encoded literal |

Repeated XOR rounds are layered representations, not cryptographic encryption. The decoding helpers and key values are present in the generated Python source.

## AST instead of text replacement

Identifier and literal changes are based on Python syntax nodes. This avoids replacing text inside comments, unrelated attribute names, and protected syntax such as docstrings, f-string text fragments, and structural pattern constants.

## Conservative scope handling

Function-local renaming can interact with reflection, closures, class bodies, comprehensions, and other language features. SATANOBF disables local renaming for a file when the current scope model cannot prove that rewriting is safe. The string and integer passes remain independently available.

## Standard source output

The result remains ordinary .py source. Runtime helpers are included only when their corresponding transformations are used. SATANOBF itself is not required at runtime. The optional .pyc output is ordinary version-specific Python bytecode and is not a secure container.

## Private mappings

A mapping file can help developers diagnose transformed code, but it contains original names. Treat it as sensitive build metadata and store it separately from distributed artifacts.

## Current limitations

- Public APIs, parameters, class names, imported names, global names, and attributes are not renamed.
- Comments and formatting are not preserved because source is regenerated from the AST.
- Local renaming is intentionally skipped for files containing constructs the current scope model does not safely support, including lambdas, comprehensions, assignment expressions, pattern matching, nonlocal, dynamic scope access, frame introspection, and nested classes.
- Literal encoding preserves runtime values but does not hide the decoding mechanism from a determined analyst.
- A custom virtual-machine runtime is not included. General Python virtualization requires a separate compiler and compatibility effort.
