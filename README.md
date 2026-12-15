# SATANOBF 2.1.0

SATANOBF is an AST-based Python obfuscator with optional native runtime modes. It is an independent project and does not bundle or copy PyArmor code.

Supported interpreters: CPython 3.9 through 3.15. Native `.pyd` runtimes are built for each CPython ABI; a runtime compiled for one Python minor version is not interchangeable with another.

## Install

Stable release:

~~~powershell
python -m pip install --upgrade "git+https://github.com/satanbruleur2juif/SATANOBF.git@v2.1.0"
~~~

This installs the stable v2.1.0 release.

The v2.1.0 tag remains the previous stable release. The newer Rust backend, Argon2id password-based encryption, and CPython 3.15 updates are currently on `main` until the next versioned release. To install those changes:

~~~powershell
python -m pip install --upgrade "satanobf[protect] @ git+https://github.com/satanbruleur2juif/SATANOBF.git@main"
~~~

## Obfuscate a whole folder without typing its name

Open PowerShell inside the folder you want to protect, then run:

~~~powershell
satanobf obfuscate-all --level 5 --rename-private --runtime vm --xor
~~~

The shorter alias is:

~~~powershell
satanobf all --level 5 --rename-private --runtime vm --xor
~~~

SATANOBF processes every .py file recursively from the current working directory. By default, the output is written to a sibling folder named `<current-folder>_satanobf`, so generated files are not included in the input scan. You can choose a different output with `-o` or target a folder with `--directory`.

## Standard source obfuscation

~~~powershell
satanobf obfuscate .\main.py --level 5 --runtime native -o .\dist
~~~

This keeps the output as Python source and ships `satanobf_runtime.py` plus the optional native literal-decoder extension `_satanobf_runtime...`. The portable mode does not need a C compiler:

~~~powershell
satanobf obfuscate .\main.py --level 5 --runtime python -o .\dist
~~~

## Native VM bootstrap

VM mode keeps the entrypoint as a .py loader and stores the original code object as an AES-256-GCM encrypted payload.

~~~powershell
satanobf obfuscate .\main.py --level 5 --rename-private --runtime vm --xor --pack zlib -o .\dist
~~~

Expected output:

- `dist\main.py` — Python bootstrap with a custom Base512 private-use-symbol payload.
- `dist\_satanobf_vm.cp315-win_amd64.pyd` — example native runtime for CPython 3.15 x64 on Windows (the exact filename varies).


AES-256-GCM encrypts the marshalled Python code object. The loader contains the ciphertext in the custom Base512 private-use-symbol representation; the decryption key is stored as masked bytes and decoded through short generated names such as v1 and v2. Zlib compression is applied before encryption when the zlib pack mode is selected.

The loader authenticates and decrypts the payload with AES-GCM, applies bounded decompression, and then passes the marshalled code object to the native CPython runtime. The companion .pyd is checked against an integrity digest embedded directly in the .py loader. SATANOBF does not create .sha256 sidecars or a SHA256SUMS.txt release asset. Existing native runtimes are reused only after the current interpreter loads the required native entrypoint; otherwise SATANOBF rebuilds the extension from packaged C source. On Windows this needs compatible Microsoft C++ Build Tools.



~~~powershell
satanobf build-runtime --kind vm -o .\runtime
satanobf build-runtime --kind native -o .\runtime
satanobf build-runtime --kind both -o .\runtime
~~~

The VM mode still executes marshalled code objects using CPython's VM and remains specific to the target CPython version and platform. The AES-GCM key must be present in the offline loader, so an analyst who controls the client machine can recover it. Masking the key and using short variable names deter casual inspection but do not provide secrecy against a determined reverse engineer.

The optional `--xor` mode selects the native BLAKE2s-derived XOR container instead of the default AES-256-GCM payload. The generated .py bootstrap uses a custom Base512 (512 private-use Unicode symbols) representation, XOR-masked internal strings, and short identifiers. The Base512 layer is only an encoding; XOR is obfuscation and is weaker than AES-GCM. The paired `.pyd` remains the native CPython-VM runtime, shared by every loader in a project.

~~~powershell
satanobf obfuscate .\mon_projet --level 5 --rename-private --runtime vm --xor --pack zlib -o .\dist
~~~

## Custom native SVM2 interpreter

SVM2 is a separate native C instruction interpreter. It compiles a documented subset of Python syntax into SATANOBF's own versioned instruction format; the runtime does not deserialize marshal data or call PyEval_EvalCode.

~~~powershell
satanobf obfuscate .\main.py --level 5 --rename-private --runtime vm2 -o .\dist
satanobf all --level 5 --rename-private --runtime vm2
satanobf build-runtime --kind vm2 -o .\runtime
~~~

SVM2 currently supports module code, required positional/keyword function parameters without closures, assignments and unpacking, arithmetic and basic comparisons, boolean expressions, if/while/for (including loop-else), positional and keyword calls, common collections, attributes, indexing and slices, f-strings, and absolute imports. Unsupported syntax is rejected during compilation with a source location rather than silently emitted.

SVM2 supports simple classes with methods and inheritance, plus `try/except/else` handlers with typed or bare handlers, exception binding, and reraising unmatched exceptions. `finally` blocks and `raise from` are not supported. Other unsupported syntax includes context managers, async code, generators, lambdas, comprehensions, decorators, closures, relative or wildcard imports, chained comparisons, default or variadic function parameters, `assert`, `global`/`nonlocal`, annotations, starred call arguments, dictionary unpacking, zero-argument `super()`, class decorators/metaclasses, augmented assignment to attributes/subscripts, and future imports. SVM2 requires zlib packing and does not currently embed the offline license guard; it rejects --pack none and --license-public-key. Keep the legacy --runtime vm mode for broader compatibility with ordinary Python syntax.

An optional `--runtime-signing-key` signs the native runtime SHA-256 digest with Ed25519; the loader verifies the signature using the embedded public key. This confirms the runtime came from the holder of the signing key, but it does not prevent an analyst controlling the client from patching the local verifier.

The SVM2 payload is compressed and encrypted with AES-256-GCM. The generated loader uses a custom Base512 representation and verifies the native runtime against an inline SHA-256 digest. The AES key must still be present in the client-side loader; an analyst controlling the machine can recover it. Base512 is an encoding, not encryption, and the native extension remains specific to the target CPython ABI and platform. SVM2 is a custom bytecode interpreter, not a standalone Python implementation and not a guarantee that code cannot be recovered.

## Levels

| Level | Enabled passes |
|---|---|
| 1 | Conservative function-local renaming |
| 2 | Level 1 + string literal masking |
| 3 | Level 2 + integer literal masking |
| 4 | Level 3 + two seed-derivation rounds + safe built-in aliases |
| 5 | Level 3 + three seed-derivation rounds + safe built-in aliases |

Levels 4 and 5 can rewrite unshadowed built-in references to generated aliases (for example, `print` may become `v1`). Alias names are chosen to avoid collisions. If a built-in is shadowed in the module, SATANOBF conservatively leaves it unchanged.

## Additional transformations

`--bytes` enables encoding of bytes constants, `--floats` enables floating-point constant transforms, and `--control-flow` inverts supported conditional branches while preserving program behavior. These are source transformations, not cryptographic protection.

## Private API renaming

For internal code that is not imported by outside modules, enable the optional private-symbol pass:

~~~powershell
satanobf obfuscate .\main.py --level 5 --rename-private -o .\dist
~~~

It renames underscore-prefixed top-level functions/classes, supported underscore-prefixed class methods, and their arguments. Internal direct calls and supported `self`/`cls`/class attribute calls are rewritten too. Public top-level names are deliberately kept stable. When the file uses dynamic lookup or reflection (such as `getattr`, `globals`, `locals`, `__all__`, or reflective attributes), this pass is skipped with a warning instead of guessing. Treat underscore-prefixed APIs as private and do not import them from other modules after obfuscation.

## Other options

~~~powershell
satanobf obfuscate --help
satanobf info
satanobf check .\dist
~~~

- `--runtime none` keeps literal decoder helpers inline.
- `--pyc` additionally creates ordinary Python bytecode in `__pycache__`; it is not an extra security layer.
- `--map-file private-map.json` writes the reverse-name map. Keep it private.
- `--copy-data` copies non-Python project data files, excluding common secret files.

## Development and tests

~~~powershell
python -m pip install -e ".[dev]"
python -m pytest
~~~

The tests cover AST transformations, runtime decoding, native extension builds, legacy VM payload execution, SVM2 compilation and native execution, unsupported-syntax rejection, payload/runtime tampering, inline runtime verification, and signed-license validation.

## Limitations and responsible use

Standard source obfuscation raises the effort required for casual inspection. VM mode adds AES-256-GCM encryption, but its decryption key remains in the client-side loader and can be recovered by someone who controls the machine. Neither mode makes client-side code impossible to recover. SVM2 deliberately supports a smaller Python subset than the legacy CPython-VM mode.

## License

MIT. See LICENSE.


## Offline signed licenses

Install the optional license dependency:

~~~powershell
python -m pip install "satanobf[license]"
~~~

Generate a publisher key pair. Keep the private key offline and never commit or distribute it:

~~~powershell
$env:SATANOBF_KEY_PASSWORD = "use-a-long-local-password"
satanobf license keygen --password-env SATANOBF_KEY_PASSWORD
~~~

On the customer's computer, ask them to run satanobf license machine-id and send you the displayed hashed identifier. Issue an expiring machine-bound license:

~~~powershell
satanobf license issue --private-key .\satanobf-ed25519-private.pem --password-env SATANOBF_KEY_PASSWORD --product "MyProduct" --machine-id CUSTOMER_MACHINE_ID --expires 2027-12-31 --subject "Customer" --feature pro -o .\SATANOBF.license
~~~

Protect your script with the matching public key:

~~~powershell
satanobf obfuscate .\main.py --level 5 --rename-private --license-public-key .\satanobf-ed25519-public.pem --license-product "MyProduct" --license-file-name SATANOBF.license -o .\dist
~~~

Place the signed SATANOBF.license beside the generated .py loader. The protected program requires cryptography at runtime. You can verify a license on the current machine with satanobf license verify --public-key .\satanobf-ed25519-public.pem --license-file .\SATANOBF.license.

Licenses may be floating (omit --machine-id) and may have no expiry (omit --expires). The feature list is signed metadata for your application to inspect; SATANOBF does not automatically implement feature gating in your program.

## Encryption and key protection

The VM and SVM2 backends use AES-256-GCM authenticated encryption by default. Each payload receives fresh random key material and a fresh nonce. In the default mode, the generated loader contains an obfuscated copy of the key so it can start without asking for a secret. This is concealment, not a guarantee that a determined local analyst cannot recover the key.

For deployments where the key must not be stored in the loader, use an environment variable and Argon2id:

~~~powershell
$env:SATANOBF_SECRET = Read-Host "Build/runtime secret"
satanobf obfuscate .\main.py --runtime vm2 --encryption-password-env SATANOBF_SECRET -o .\dist
python .\dist\main.py
~~~

Keep that environment variable set when launching the generated loader. Use a high-entropy secret and install the optional protection dependencies on both the build machine and runtime machine (python -m pip install "satanobf[protect]" on the build machine; python -m pip install cryptography argon2-cffi on a machine that only runs the loader). Argon2id uses time cost 3, 64 MiB memory, one lane, a random 16-byte salt, and derives a 256-bit AES key. The secret itself is not written into the loader. The derived key necessarily exists in process memory while the program runs.

The --encryption-password-env option supports --runtime vm and --runtime vm2; it cannot be combined with --xor. XOR is a compatibility obfuscation layer, not secure encryption. Ed25519 runtime signatures authenticate the runtime publisher and SHA-256 checks its exact contents; signatures provide authenticity/integrity, not payload confidentiality. Password-protected Ed25519 private-key files can be unlocked with --runtime-signing-password-env.

## Python-to-Rust native executable

The optional Rust backend translates one Python file from a deliberately limited, statically typed subset into ordinary Rust source. It does not embed CPython or bundle a Python interpreter. A stable Rust toolchain with `rustc` available on PATH is required.

Generate Rust source:

~~~powershell
satanobf obfuscate .\\main.py --to-rust -o .\\dist
~~~

Generate Rust source and compile it to a Windows executable:

~~~powershell
satanobf obfuscate .\\main.py --to-rust --compile --rust-optimize 3 --verify -o .\\dist
~~~

On Windows, the output is `dist\\main.rs` and `dist\\main.exe`. You may pass `--rustc` to select a compiler. Supported constructs include typed functions (parameters need annotations), scalar values (`int`, `float`, `bool`, `str`), arithmetic, comparisons, boolean conditions, `if`, `while`, `for ... in range(...)` with step one, `print`, f-strings, and simple returns. Imports, classes, collections, exceptions, async code, dynamic Python behavior, and untyped function parameters are rejected with a source location. Python integers are limited to signed 64-bit values. Review and test the generated executable.

The Rust backend is separate from VM encryption. AES-256-GCM protects VM/VM2 payloads; a native Rust executable is compiled machine code, not an encrypted Python payload. Distributed executables can still be reverse-engineered.

## Cython native module compilation

Install the optional native compiler dependency and use a C/C++ toolchain:

~~~powershell
python -m pip install "satanobf[native]"
satanobf obfuscate .\main.py --level 5 --rename-private --compile-cython --cython-optimize 3 -o .\dist
~~~

This compiles the complete transformed file to a native extension and leaves a .py loader beside it. The extension is specific to the Python version, operating system, and CPU architecture used to build it. It is not a custom interpreter and does not make code unrecoverable. The default Cython optimization level is 3; on MSVC the highest supported level maps to /O2.

## Optional Themida integration (Windows)

Create and configure your own Themida project for the generated .pyd, then run:

~~~powershell
satanobf obfuscate .\main.py --level 5 --compile-cython --themida-exe "C:\Tools\Themida\Themida.exe" --themida-project .\project.tmd -o .\dist
~~~

SATANOBF invokes Themida's documented /protect flow with explicit input and output files, then checks that the produced file is a PE image before replacing the unprotected extension. You must own and install Themida and provide a project configured for the generated extension. Review its output and test the protected build on the target machine.


## Build verification and reports

Run a compatibility check before choosing SVM2:

~~~powershell
satanobf check .\main.py --runtime vm2
~~~

After an obfuscation build, `--verify` syntax-checks generated Python loaders
and confirms required native runtime files exist. It does not execute the
protected program.

~~~powershell
satanobf obfuscate .\main.py --level 5 --rename-private --runtime vm --verify --report .\dist\report.json -o .\dist
~~~

`--report [path]` writes a JSON build summary containing enabled options,
per-file sizes, renaming counts, warnings, runtime artifacts and verification
status. Reports may contain local paths; keep them private when necessary.

## Important limits

Offline signatures stop a customer from editing a license document without the signing key, but the client verifier can still be patched and a local clock can be changed. Machine IDs are hashed locally, not guaranteed to be permanent hardware identities. Keep the private signing key separate from releases and source control. Native .pyd files can be reverse-engineered, and Cython compilation is not a substitute for keeping sensitive server logic off the client.


For project builds, SATANOBF can rename private top-level functions and classes imported through static `from module import name` statements, including relative imports, and updates matching keyword arguments. If a target is accessed through a module import or wildcard import, its private names are left unchanged with a warning. Reflection-heavy projects are also left unchanged with a warning. Private class methods are not renamed in project mode.
