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

The VM loader pins the companion runtime with its SHA-256 digest. For an additional publisher-authenticity check, `--runtime-signing-key` signs that digest with Ed25519 and embeds the signature and public key in each loader. The private key is never copied into the output.

Reuse an Ed25519 key pair created with `satanobf license keygen`; keep the private key offline. For an encrypted private key, supply its password through `--runtime-signing-password-env`.

Example:

```powershell
satanobf obfuscate .\main.py --runtime vm --runtime-signing-key .\satanobf-ed25519-private.pem -o .\dist
```

Runtime signature verification uses the Ed25519 public key embedded in the loader. It supplements the SHA-256 pin; it does not prevent an analyst who can modify the loader itself from patching the check.

## Syntax check

`satanobf check <path>` validates Python syntax across a file or project directory without modifying the input.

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

Generated scripts using `--runtime python` import a companion satanobf_runtime.py. That facade tries to import _satanobf_runtime, a native CPython extension; if it is absent or incompatible, the pure-Python implementation is used. Decoded literal values are cached so a string or integer inside a hot loop is not decoded again on every iteration. With `--runtime none`, cached decoder helpers are embedded directly in the generated source. In this self-contained mode, `--xor` uses a versioned BLAKE2s stream with a per-literal seed, nonce, and length binding.

The CLI can compile this extension for the active interpreter with --runtime native or satanobf build-runtime. On Windows the result is a .pyd; on Linux and macOS it is a .so. Native extensions are tied to the Python ABI, operating system, and CPU architecture. A separately built extension is needed for each supported target.

## AST and scope safety

Identifier and literal changes use Python syntax nodes rather than text replacement. The local-name pass is conservative and can be disabled for files containing constructs that the current scope model cannot prove safe.

Built-in aliasing uses a whole-module binding scan. A built-in is only aliased when it is referenced and no binding with that name appears in the module. This conservative policy avoids changing a local variable or imported symbol that happens to share a built-in's name. Attribute names, comments, string contents, and keyword labels are left alone.

## Limitations

- Public APIs, class attributes, imports, and general module globals are not renamed. Private definitions and their internal arguments can be renamed with `--rename-private`.
- Local renaming is skipped for dynamic scope access, lambdas, comprehensions, assignment expressions, pattern matching, nonlocal, frame introspection, and nested classes.
- String, integer, bytes, and float encoding is reversible at runtime; it is not cryptographic encryption.
- The standard native runtime only accelerates literal decoding. The VM runtime executes CPython-marshalled code objects and is tied to the target CPython ABI and platform.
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

`satanobf check INPUT` validates Python syntax before a build without writing output.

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

VM can derive its AES-256-GCM payload key from a runtime environment-variable secret using Argon2id (time cost 3, 64 MiB memory, parallelism 1, 16-byte random salt, 32-byte output). This mode does not embed the derived key in the generated loader. A unique salt and nonce are used for each encrypted payload. The loader reads the environment variable, derives the key, authenticates the payload, and decrypts it in memory. The environment variable must be set both during the build and when the loader runs. The argon2-cffi and cryptography packages are required on the machine running the loader.

In the default mode, a random AES-256-GCM key is obfuscated in the loader for automatic startup. This is not equivalent to keeping the key secret from a local analyst. In either mode, decrypted code and derived keys exist in process memory at runtime. The optional --xor VM format uses a versioned BLAKE2s stream with a fresh seed and nonce; its counter blocks are bound to the total payload length. The seed remains in the payload, so XOR is obfuscation and corruption detection, not secure encryption. Ed25519 runtime signatures provide publisher authenticity, while SHA-256 pins the native runtime contents; neither replaces AES-GCM confidentiality.


## CPython compatibility

SATANOBF targets CPython 3.9 through 3.15. Windows CI runs the unit suite and builds the native literal-decoder and VM extensions for each listed CPython minor version. A compiled extension is tied to its CPython ABI, operating system, and architecture, so distribute the matching runtime build for the target interpreter. Python 3.15 support uses Cython 3.3 or newer for Cython-based native module builds.



## Self-contained source XOR

Use `satanobf obfuscate INPUT.py --level 5 --xor --runtime none` to encode
string, integer, bytes, and float literals without the VM runtime or a companion
runtime module. The generated decoder relies only on `hashlib` and `functools`
from the Python standard library. Decoder results are memoized after first use.
XOR and its embedded seed are reversible by someone who can inspect or execute
the protected artifact; this raises casual inspection effort but does not provide
cryptographic confidentiality.
