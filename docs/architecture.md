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
    +--> optional string, integer, bytes, and float literal encoding, plus conditional branch inversion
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

## Native runtime signatures

The VM and SVM2 loaders pin the companion runtime with its SHA-256 digest. For an additional publisher-authenticity check, `--runtime-signing-key` signs that digest with Ed25519 and embeds the signature and public key in each loader. The private key is never copied into the output.

Reuse an Ed25519 key pair created with `satanobf license keygen`; keep the private key offline. For an encrypted private key, supply its password through `--runtime-signing-password-env`.

Example:

```powershell
satanobf obfuscate .\main.py --runtime vm2 --runtime-signing-key .\satanobf-ed25519-private.pem -o .\dist
```

Runtime signature verification uses the Ed25519 public key embedded in the loader. It supplements the SHA-256 pin; it does not prevent an analyst who can modify the loader itself from patching the check.

## Compatibility check

`satanobf check <path> --runtime vm2` validates every Python file against the supported SVM2 compiler subset before obfuscation. It reports every incompatible file instead of stopping at the first one. The default `--runtime python` check validates Python syntax only.

## Batch command

`satanobf obfuscate-all` (alias `satanobf all`) uses the current working directory by default and processes every Python file recursively. The default output is a sibling directory, which prevents output files from being mistaken for fresh inputs on repeated runs. An alternate input can be supplied through `--directory`.

## SVM2 custom interpreter

The opt-in --runtime vm2 path compiles source into a versioned SVM2 instruction stream in vm2.py. The loader compresses the serialized instruction data, encrypts it with AES-256-GCM, encodes the resulting bytes with the custom Base512 alphabet, and checks the companion _satanobf_vm2 extension against an inline SHA-256 digest.

The native vm2_runtime.c extension parses the SVM2 payload and executes its own instruction dispatch loop using Python C-API objects. It does not deserialize CPython marshal code objects and does not call PyEval_EvalCode. It remains a CPython extension and therefore requires a build for each target Python ABI, operating system, and architecture.

SVM2 format v4 assigns a fresh non-zero 8-bit opcode key to every compiled module, function, and class scope. The compiler encodes each instruction ID with that scope's key; the C interpreter decodes it immediately before dispatch. Nested function and class programs carry independent keys. This diversifies instruction values between scopes and builds, but it is not encryption or a replacement for AES-GCM payload protection.

The SVM2 instruction set supports module code, required positional/keyword functions without closures, simple classes with methods and inheritance, try/except handlers with multiple exception types and an optional else block, assignments/unpacking, arithmetic, basic comparisons, booleans, if/while/for with loop-else, positional/keyword calls, common collections, attributes, indexing/slices, f-strings, and absolute imports. Local-name tables preserve Python's function-local binding behavior, class bodies use Python-style name fallback, and nested interpreter calls use CPython's recursion guard. Unsupported AST constructs are rejected with a line/column diagnostic. Loop breaks release their active iterator before leaving the loop, and invalid Python constructs are rejected by CPython's compiler before bytecode is emitted. Finally blocks, async/generators, lambdas, comprehensions, decorators, closures, relative/wildcard imports, chained comparisons, default/variadic function signatures, global/nonlocal, annotations, starred call arguments, dictionary unpacking, zero-argument super(), class decorators/metaclasses, and augmented attribute/subscript assignment remain unsupported.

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
- String, integer, bytes, and float encoding is reversible at runtime; it is not cryptographic encryption.
- The standard native runtime only accelerates literal decoding. The legacy VM runtime executes CPython-marshalled code objects. SVM2 has a custom instruction interpreter but supports only its documented Python subset.
- The optional .pyc output is ordinary version-specific Python bytecode.
- Comments and formatting are not preserved because source is regenerated from the AST.


 
## Project-wide private renaming

Project mode uses a dedicated AST pass to identify uniquely named project modules.
It updates static `from module import private_name` imports and matching keyword
arguments, including relative imports. A module accessed through `import module`
or a wildcard import is kept unchanged because attribute and exported-name usage
cannot be resolved safely. Reflection-heavy projects are skipped with a warning.
Private class methods remain unchanged in project mode.


## Build diagnostics

`satanobf check INPUT --runtime vm2` validates source files against the
supported SVM2 compiler subset before a build. It reports incompatible files
without writing output.

The optional `--verify` flag compiles generated Python loaders and checks that
required native artifacts exist and are non-empty. It does not execute
generated code.

The optional `--report` flag writes a JSON summary containing effective
transformation options, file sizes, renaming counts, warnings, runtime
artifact paths and verification status.


## Python-to-Rust backend

The optional `--to-rust` route parses one Python source file and emits ordinary Rust from a conservative AST subset. It requires explicit scalar annotations on function parameters, generates Rust `main`, and rejects unsupported syntax rather than copying Python into a launcher. `--compile` invokes the external `rustc` compiler with the selected optimization level. The output targets the build host; a Windows `.exe` is produced when compiling on Windows.

Supported types are `i64`, `f64`, `bool`, and `String`. The current subset includes simple assignments, typed functions, scalar expressions, `if`, `while`, `range` loops with step one, formatted strings, `print`, and returns. Imports, classes, collections, exceptions, asynchronous constructs, dynamic calls, and general Python object semantics are rejected. Python integers are limited to signed 64-bit values. Overflow and floating-point edge cases may differ from CPython.

This backend is independent of VM encryption. AES-256-GCM protects VM payloads, while Rust compilation emits machine code. A native executable is not an encrypted source container and is still subject to reverse engineering.


## Password-derived payload encryption

VM and SVM2 can derive their AES-256-GCM payload key from a runtime environment-variable secret using Argon2id (time cost 3, 64 MiB memory, parallelism 1, 16-byte random salt, 32-byte output). This mode does not embed the derived key in the generated loader. A unique salt and nonce are used for each encrypted payload. The loader reads the environment variable, derives the key, authenticates the payload, and decrypts it in memory. The environment variable must be set both during the build and when the loader runs. The argon2-cffi and cryptography packages are required on the machine running the loader.

In the default mode, a random AES-256-GCM key is obfuscated in the loader for automatic startup. This is not equivalent to keeping the key secret from a local analyst. In either mode, decrypted code and derived keys exist in process memory at runtime. XOR mode remains a compatibility obfuscation option and is not secure encryption. Ed25519 runtime signatures provide publisher authenticity, while SHA-256 pins the native runtime contents; neither replaces AES-GCM confidentiality.


## CPython compatibility

SATANOBF targets CPython 3.9 through 3.15. Windows CI runs the unit suite and builds the native literal-decoder, legacy VM, and SVM2 extensions for each listed CPython minor version. A compiled extension is tied to its CPython ABI, operating system, and architecture, so distribute the matching runtime build for the target interpreter. Python 3.15 support uses Cython 3.3 or newer for Cython-based native module builds.
