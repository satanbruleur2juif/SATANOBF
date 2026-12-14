# SATANOBF Architecture

## Pipeline

~~~text
Python source
    |
    v
AST parsing and syntax validation
    |
    +--> scope-safety inspection and local-name planning
    |
    +--> optional safe built-in aliasing
    |
    +--> optional string and integer literal encoding
    |
    v
AST source generation and compile() validation
    |
    +--> generated module imports satanobf_runtime
    |
    +--> portable runtime facade decodes values
    |
    +--> optional CPython C extension accelerates XOR decoding
    v
output source + runtime facade + optional native extension
~~~

## Batch command

`satanobf obfuscate-all` (alias `satanobf all`) uses the current working directory by default and processes every Python file recursively. The default output is a sibling directory, which prevents output files from being mistaken for fresh inputs on repeated runs. An alternate input can be supplied through `--directory`.

## Levels

| Level | Passes |
|---|---|
| 1 | Conservative function-local renaming |
| 2 | Level 1 + runtime XOR string encoding |
| 3 | Level 2 + runtime XOR integer encoding |
| 4 | Level 3 + two XOR rounds and built-in aliases |
| 5 | Level 3 + three XOR rounds and built-in aliases |

## Private symbol pass

The opt-in `--rename-private` pass changes underscore-prefixed top-level function/class definitions, private methods in top-level classes, and their argument names. It rewrites direct function calls and supported `self`/`cls`/class attribute references. Public top-level names remain stable. Dynamic/reflection-heavy files are skipped with a warning; the pass is intentionally conservative and does not promise support for indirect aliases or external imports of private names.

## Runtime boundary

Generated scripts import a companion satanobf_runtime.py. That facade tries to import _satanobf_runtime, a native CPython extension. If the extension is absent or not compatible with the current interpreter, the runtime uses its Python implementation instead. The native extension is deliberately small: it provides an XOR byte decoder, not a Python VM or an anti-analysis subsystem.

The CLI can compile this extension for the active interpreter with --runtime native or satanobf build-runtime. On Windows the result is a .pyd; on Linux and macOS it is a .so. Native extensions are tied to the Python ABI, operating system, and CPU architecture. A separately built extension is needed for each supported target.

## AST and scope safety

Identifier and literal changes use Python syntax nodes rather than text replacement. The local-name pass is conservative and can be disabled for files containing constructs that the current scope model cannot prove safe.

Built-in aliasing uses a whole-module binding scan. A built-in is only aliased when it is referenced and no binding with that name appears in the module. This conservative policy avoids changing a local variable or imported symbol that happens to share a built-in's name. Attribute names, comments, string contents, and keyword labels are left alone.

## Limitations

- Public APIs, class attributes, imports, and general module globals are not renamed. Private definitions and their internal arguments can be renamed with `--rename-private`.
- Local renaming is skipped for dynamic scope access, lambdas, comprehensions, assignment expressions, pattern matching, nonlocal, frame introspection, and nested classes.
- String and integer encoding is reversible at runtime; it is not cryptographic encryption.
- The native runtime only accelerates decoding. It does not virtualize arbitrary Python functions or encrypt all code objects.
- The optional .pyc output is ordinary version-specific Python bytecode.
- Comments and formatting are not preserved because source is regenerated from the AST.
