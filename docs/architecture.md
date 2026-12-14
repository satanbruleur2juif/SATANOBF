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

## SVM2 custom interpreter

The opt-in --runtime vm2 path compiles source into a versioned SVM2 instruction stream in vm2.py. The loader compresses the serialized instruction data, encrypts it with AES-256-GCM, encodes the resulting bytes with the custom Base512 alphabet, and checks the companion _satanobf_vm2 extension against an inline SHA-256 digest.

The native vm2_runtime.c extension parses the SVM2 payload and executes its own instruction dispatch loop using Python C-API objects. It does not deserialize CPython marshal code objects and does not call PyEval_EvalCode. It remains a CPython extension and therefore requires a build for each target Python ABI, operating system, and architecture.

The first SVM2 subset includes module code, required positional/keyword functions without closures, assignments/unpacking, arithmetic, basic comparisons, booleans, if/while/for with loop-else, positional/keyword calls, common collections, attributes, indexing/slices, f-strings, and absolute imports. Local-name tables preserve Python's function-local binding behavior, and nested interpreter calls use CPython's recursion guard. Unsupported AST constructs are rejected with a line/column diagnostic. Loop breaks release their active iterator before leaving the loop, and invalid Python constructs are rejected by CPython's compiler before bytecode is emitted. Classes, exceptions, context managers, async/generators, lambdas, comprehensions, decorators, closures, relative/wildcard imports, chained comparisons, default/variadic function signatures, raise/assert, global/nonlocal, annotations, starred call arguments, dictionary unpacking, and augmented attribute/subscript assignment are outside the initial subset.

AES-GCM authenticates the payload, but the decryption key is included in the offline loader and can be recovered by someone controlling the client machine. Base512 is an encoding, not encryption. SVM2 raises reverse-engineering effort; it does not provide unrecoverable client-side secrecy.

## Levels

| Level | Passes |
|---|---|
| 1 | Conservative function-local renaming |
| 2 | Level 1 + runtime XOR string encoding |
| 3 | Level 2 + runtime XOR integer encoding |
| 4 | Level 3 + two XOR rounds and built-in aliases |
| 5 | Level 3 + three XOR rounds and built-in aliases |

## Private symbol pass

The opt-in `--rename-private` pass changes underscore-prefixed top-level function/class definitions and their internal direct references. In a project build, static `from module import _private` imports and `module._private` references are rewritten when the imported module is part of the project. Project builds leave private class method names and private function parameter names unchanged because instance types and dynamic `**kwargs` values cannot be proven safely across arbitrary modules. A reflection scan disables project-wide private renaming if dynamic name access is present; a root-level package is also skipped because its import name cannot be inferred from its contents alone. External imports and dynamic lookups are not rewritten.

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
- The standard native runtime only accelerates literal decoding. The legacy VM runtime executes CPython-marshalled code objects. SVM2 has a custom instruction interpreter but supports only its documented Python subset.
- The optional .pyc output is ordinary version-specific Python bytecode.
- Comments and formatting are not preserved because source is regenerated from the AST.


## Build diagnostics

`satanobf check INPUT` validates Python syntax without writing files. Passing
`--runtime vm2` also asks the SVM2 compiler to validate each source file against
its currently supported subset. The checker reports one compiler diagnostic per
incompatible file; it does not claim that VM2 supports all Python syntax.

The optional `--verify` flag compiles each generated Python loader/helper and
checks that the expected native artifacts exist and are non-empty. It does not
execute generated programs, since running arbitrary project code during a build
could trigger side effects.

The optional `--report` flag writes a JSON build summary with per-file sizes,
mapping counts, warnings, runtime artifact paths, and verification status.
