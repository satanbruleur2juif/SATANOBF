# SATANOBF 1.5.0

SATANOBF is an AST-based Python obfuscator with optional native runtime modes. It is an independent project and does not bundle or copy PyArmor code.

## Install

~~~powershell
python -m pip install --upgrade "git+https://github.com/satanbruleur2juif/SATANOBF.git"
~~~

## Standard source obfuscation

~~~powershell
satanobf obfuscate .\main.py --level 5 --runtime native -o .\dist
~~~

This keeps the output as Python source and ships `satanobf_runtime.py` plus the optional native literal-decoder extension `_satanobf_runtime...`. The portable mode does not need a C compiler:

~~~powershell
satanobf obfuscate .\main.py --level 5 --runtime python -o .\dist
~~~

## Native VM bootstrap

VM mode keeps the output file as `.py`. The loader uses a compact bootstrap pattern inspired by native-runtime protectors: it checks the exact companion runtime and then makes one call to `__satanobf__(__name__, __file__, blob)`.

~~~powershell
satanobf obfuscate .\main.py --level 5 --runtime vm --xor --pack zlib --anti-tamper -o .\dist
~~~

Expected output:

- `dist\main.py` — Python bootstrap with a binary byte-array payload.
- `dist\_satanobf_vm.cp314-win_amd64.pyd` — native runtime for the active Python 3.14 x64 installation (the exact filename varies).
- `dist\_satanobf_vm.cp314-win_amd64.pyd.sha256` — checksum sidecar for runtime reuse.

The bootstrap stores a versioned binary container with a magic value, flags, a random nonce, per-payload seed, integrity metadata, and the packed payload. It does not use Base64. The XOR stream uses domain-separated BLAKE2s derivation, a nonce, and a 64-bit block counter. Zlib compression happens before the XOR transform.

The runtime enforces a 64 MiB packed-payload limit and a 128 MiB unpacked-payload limit. It rejects malformed headers, unsupported flags, truncated compressed streams, trailing compressed data, invalid integrity tags, and mismatched SHA-256 digests. The generated bootstrap also hashes the exact adjacent .pyd before loading it. If a previously present runtime has no valid sidecar, SATANOBF does not silently reuse it: it rebuilds the extension from packaged C source. On Windows this needs compatible Microsoft C++ Build Tools.

You can download the `.pyd` and matching `.pyd.sha256` assets from the GitHub Release. Keep them together and extract both beside the generated loader before running it.

~~~powershell
satanobf build-runtime --kind vm -o .\runtime
satanobf build-runtime --kind native -o .\runtime
satanobf build-runtime --kind both -o .\runtime
~~~

The binary format is experimental and tied to CPython's `marshal` format. The extension delegates the code object to CPython's own VM; it is not a new Python interpreter. The seed and integrity metadata ship in the loader, so a determined analyst can recover the payload and recompute local checks. The SHA-256 values and BLAKE2s tag provide integrity/tamper evidence against accidental or unsophisticated changes, not a cryptographic guarantee against an attacker who can modify both the loader and runtime.

## Levels

| Level | Enabled passes |
|---|---|
| 1 | Conservative function-local renaming |
| 2 | Level 1 + string literal masking |
| 3 | Level 2 + integer literal masking |
| 4 | Level 3 + two seed-derivation rounds + safe built-in aliases |
| 5 | Level 3 + three seed-derivation rounds + safe built-in aliases |

Levels 4 and 5 can rewrite unshadowed built-in references to generated aliases (for example, `print` may become `v1`). Alias names are chosen to avoid collisions. If a built-in is shadowed in the module, SATANOBF conservatively leaves it unchanged.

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

The tests cover AST transformations, runtime decoding, native extension builds, VM payload execution, integrity failures, runtime-file verification, and checksum sidecars.

## Limitations and responsible use

Obfuscation raises the effort required for casual inspection; it is not encryption and cannot make client-side code impossible to recover. Do not use anti-tamper checks to conceal harmful behavior or interfere with a user's system. Keep clean source backups and test each build with its exact target Python interpreter. Use SATANOBF only on code you own or are authorized to modify and distribute.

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

## Important limits

Offline signatures stop a customer from editing a license document without the signing key, but the client verifier can still be patched and a local clock can be changed. Machine IDs are hashed locally, not guaranteed to be permanent hardware identities. Keep the private signing key separate from releases and source control. Native .pyd files can be reverse-engineered, and Cython compilation is not a substitute for keeping sensitive server logic off the client.
