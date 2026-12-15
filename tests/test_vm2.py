from __future__ import annotations

import ast
import hashlib
import importlib.util
import shutil
import sys
from pathlib import Path

import pytest

from satanobf.native import build_vm2_runtime
from satanobf.vm2 import VM2CompileError, compile_source, create_vm2_payload, render_vm2_loader


def _load_runtime(path: Path):
    spec = importlib.util.spec_from_file_location("_satanobf_vm2", str(path))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["_satanobf_vm2"] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop("_satanobf_vm2", None)
        raise
    return module


@pytest.fixture(scope="session")
def vm2_runtime_path(tmp_path_factory) -> Path:
    return build_vm2_runtime(tmp_path_factory.mktemp("satanobf-vm2-runtime"))


@pytest.fixture(scope="session")
def vm2_native_runtime(vm2_runtime_path):
    return _load_runtime(vm2_runtime_path)


def _copy_vm2_runtime(source: Path, output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    destination = output_dir / source.name
    shutil.copy2(source, destination)
    return destination


def _patch_cli_runtime_builder(monkeypatch, runtime_path: Path) -> None:
    import satanobf.cli as cli

    monkeypatch.setattr(
        cli,
        "build_vm2_runtime",
        lambda output_dir: _copy_vm2_runtime(runtime_path, Path(output_dir)),
    )


def test_svm2_compiles_and_executes_custom_instructions(tmp_path: Path, vm2_native_runtime):
    source = """
import math
from types import SimpleNamespace
def add(left, right):
    return left + right
total = 0
for item in range(5):
    if item % 2 == 0:
        total += item
first, second = (20, 22)
answer = add(right=second, left=first) + total
label = f"result={answer:02d}"
root = math.sqrt(81)
items = [1, 2, 3, 4]
middle = items[1:3]
items[0] = 99
box = SimpleNamespace()
box.value = 17
mapping = {"first": 1, "second": 2, "third": 3}
mapping_order = list(mapping)
keyword_mapping = dict(alpha=1, beta=2, gamma=3)
keyword_order = list(keyword_mapping)
"""
    program = compile_source(source)
    assert program["version"] == 4
    assert program["code"]
    assert all(isinstance(item[0], int) for item in program["code"])

    runtime = vm2_native_runtime
    namespace = {"__name__": "__main__", "__file__": str(tmp_path / "sample.py")}
    runtime.run(create_vm2_payload(source), namespace)

    assert namespace["answer"] == 48
    assert namespace["label"] == "result=48"
    assert namespace["root"] == 9
    assert namespace["middle"] == [2, 3]
    assert namespace["items"] == [99, 2, 3, 4]
    assert namespace["box"].value == 17
    assert namespace["mapping_order"] == ["first", "second", "third"]
    assert namespace["keyword_order"] == ["alpha", "beta", "gamma"]


def test_svm2_randomizes_opcode_values_per_compiled_scope():
    program = compile_source("VALUE = 42\n")
    key = program["opcode_key"]
    assert isinstance(key, int) and 1 <= key <= 255
    assert [opcode ^ key for opcode, _ in program["code"]] == [0, 2, 0, 22]

    nested = compile_source("def calculate():\n    return 42\n")
    parent_key = nested["opcode_key"]
    function_program = next(
        argument
        for opcode, argument in nested["code"]
        if (opcode ^ parent_key) == 21
    )
    child_key = function_program["opcode_key"]
    assert isinstance(child_key, int) and 1 <= child_key <= 255
    assert [opcode ^ child_key for opcode, _ in function_program["code"]] == [0, 22, 0, 22]


def test_svm2_for_else_runs_only_when_loop_exhausts(tmp_path: Path, vm2_native_runtime):
    source = """
normal = []
for item in range(3):
    normal.append(item)
else:
    normal.append("done")
broken = []
for item in range(3):
    if item == 1:
        break
    broken.append(item)
else:
    broken.append("wrong")
"""
    runtime = vm2_native_runtime
    namespace = {"__name__": "__main__", "__file__": str(tmp_path / "loop.py")}
    runtime.run(create_vm2_payload(source), namespace)
    assert namespace["normal"] == [0, 1, 2, "done"]
    assert namespace["broken"] == [0]


def test_svm2_import_without_alias_loads_dotted_package(tmp_path: Path, vm2_native_runtime):
    source = "import xml.etree\nHAS_ETREE = hasattr(xml, 'etree')\n"
    runtime = vm2_native_runtime
    namespace = {"__name__": "__main__", "__file__": str(tmp_path / "import.py")}
    runtime.run(create_vm2_payload(source), namespace)
    assert namespace["HAS_ETREE"] is True


def test_svm2_rejects_annotations_instead_of_silently_dropping_them():
    with pytest.raises(VM2CompileError, match="Annotated assignments"):
        compile_source("value: int = 3\n")
    with pytest.raises(VM2CompileError, match="Function annotations"):
        compile_source("def add(value: int) -> int:\n    return value\n")


def test_svm2_supports_import_from_and_byte_constants(tmp_path: Path, vm2_native_runtime):
    source = """
from math import ceil
raw = b"abc"
rounded = ceil(2.1)
value = raw[1]
"""
    runtime = vm2_native_runtime
    namespace = {"__name__": "__main__", "__file__": str(tmp_path / "sample.py")}
    runtime.run(create_vm2_payload(source), namespace)
    assert namespace["raw"] == b"abc"
    assert namespace["rounded"] == 3
    assert namespace["value"] == 98


def test_svm2_loader_verifies_and_runs_its_native_runtime(tmp_path: Path, vm2_runtime_path: Path, vm2_native_runtime):
    runtime_path = _copy_vm2_runtime(vm2_runtime_path, tmp_path)
    payload = create_vm2_payload("def answer():\n    return 40 + 2\nRESULT = answer()\n")
    import hashlib

    loader = render_vm2_loader(
        payload, runtime_path.name, hashlib.sha256(runtime_path.read_bytes()).hexdigest()
    )
    script = tmp_path / "protected.py"
    script.write_text(loader, encoding="utf-8")
    namespace = {"__name__": "__main__", "__file__": str(script)}
    exec(compile(loader, str(script), "exec"), namespace)
    assert namespace["RESULT"] == 42
    assert callable(namespace["answer"])
    assert "RESULT = 42" not in loader
    assert "AESGCM" in loader


def test_svm2_loader_rejects_modified_native_runtime(tmp_path: Path, vm2_runtime_path: Path):
    runtime_path = _copy_vm2_runtime(vm2_runtime_path, tmp_path)
    import hashlib

    payload = create_vm2_payload("VALUE = 1\n")
    loader = render_vm2_loader(
        payload, runtime_path.name, hashlib.sha256(runtime_path.read_bytes()).hexdigest()
    )
    original = runtime_path.read_bytes()
    runtime_path.write_bytes(original[:-1] + bytes((original[-1] ^ 1,)))
    script = tmp_path / "tampered.py"
    script.write_text(loader, encoding="utf-8")
    with pytest.raises(ImportError, match="verification failed"):
        exec(compile(loader, str(script), "exec"), {
            "__name__": "__main__",
            "__file__": str(script),
        })


def test_svm2_rejects_python_features_outside_its_supported_subset():
    with pytest.raises(VM2CompileError, match="try/finally"):
        compile_source("try:\n    value = 1\nfinally:\n    value = 2\n")
    with pytest.raises(VM2CompileError, match="Closures are not supported"):
        compile_source(
            "def outer():\n    value = 4\n    def inner():\n        return value\n    return inner()\n"
        )
    with pytest.raises(VM2CompileError, match="Closures are not supported"):
        compile_source(
            "def outer():\n"
            "    value = 4\n"
            "    def middle():\n"
            "        def inner():\n"
            "            return value\n"
            "        return inner()\n"
            "    return middle()\n"
        )
    with pytest.raises(VM2CompileError, match="required positional/keyword"):
        compile_source("def add(value=1):\n    return value\n")


def test_svm2_cli_processes_a_project_with_one_shared_runtime(tmp_path: Path, monkeypatch, vm2_runtime_path: Path):
    from satanobf.cli import main
    import runpy

    project = tmp_path / "project"
    package = project / "pkg"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "worker.py").write_text(
        "def answer():\n    return 40 + 2\n", encoding="utf-8"
    )
    (project / "main.py").write_text(
        "from pkg.worker import answer\nRESULT = answer()\n", encoding="utf-8"
    )

    output = tmp_path / "dist"
    _patch_cli_runtime_builder(monkeypatch, vm2_runtime_path)
    assert main([
        "obfuscate", str(project), "--level", "1", "--runtime", "vm2", "-o", str(output)
    ]) == 0

    runtimes = list(output.glob("_satanobf_vm2*.pyd")) or list(output.glob("_satanobf_vm2*.so"))
    assert len(runtimes) == 1
    assert (output / "main.py").is_file()
    assert (output / "pkg" / "worker.py").is_file()
    monkeypatch.syspath_prepend(str(output))
    namespace = runpy.run_path(str(output / "main.py"))
    assert namespace["RESULT"] == 42


def test_svm2_loader_authenticates_modified_payload(tmp_path: Path, vm2_runtime_path: Path, vm2_native_runtime):
    runtime_path = _copy_vm2_runtime(vm2_runtime_path, tmp_path)
    payload = create_vm2_payload("VALUE = 'authenticated payload'\n")
    import hashlib

    loader = render_vm2_loader(
        payload, runtime_path.name, hashlib.sha256(runtime_path.read_bytes()).hexdigest()
    )
    lines = loader.splitlines()
    index = next(i for i, line in enumerate(lines) if line.startswith("_b = _d("))
    line = lines[index]
    argument_start = line.index("_d(") + len("_d(")
    argument_end = line.rfind(", ")
    encoded = ast.literal_eval(line[argument_start:argument_end])
    position = 20
    altered_symbol = chr(0xE000 + ((ord(encoded[position]) - 0xE000 + 1) % 512))
    altered = encoded[:position] + altered_symbol + encoded[position + 1:]
    lines[index] = line[:argument_start] + repr(altered) + line[argument_end:]
    script = tmp_path / "tampered_payload.py"
    script.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(Exception):
        exec(compile(script.read_text(encoding="utf-8"), str(script), "exec"), {
            "__name__": "__main__",
            "__file__": str(script),
        })


def test_svm2_respects_python_local_name_binding(tmp_path: Path, vm2_native_runtime):
    source = """
SHARED = 7
def read_global():
    return SHARED
def read_local_before_assignment():
    return SHARED
    SHARED = 9
"""
    runtime = vm2_native_runtime
    namespace = {"__name__": "__main__", "__file__": str(tmp_path / "scope.py")}
    runtime.run(create_vm2_payload(source), namespace)
    assert namespace["read_global"]() == 7
    with pytest.raises(UnboundLocalError):
        namespace["read_local_before_assignment"]()


def test_svm2_recursive_functions_respect_python_recursion_limit(tmp_path: Path, vm2_native_runtime):
    source = """
def descend(value):
    if value <= 0:
        return 0
    return descend(value - 1) + 1
RESULT = descend(50)
"""
    runtime = vm2_native_runtime
    namespace = {"__name__": "__main__", "__file__": str(tmp_path / "recursive.py")}
    runtime.run(create_vm2_payload(source), namespace)
    assert namespace["RESULT"] == 50
    with pytest.raises(RecursionError):
        namespace["descend"](5000)


def test_svm2_all_alias_uses_one_runtime_from_current_directory(tmp_path: Path, monkeypatch, vm2_runtime_path: Path):
    from satanobf.cli import main
    import runpy

    project = tmp_path / "batch"
    project.mkdir()
    (project / "main.py").write_text(
        "def answer():\n    return 40 + 2\nRESULT = answer()\n", encoding="utf-8"
    )
    monkeypatch.chdir(project)
    _patch_cli_runtime_builder(monkeypatch, vm2_runtime_path)
    assert main(["all", "--level", "1", "--runtime", "vm2"]) == 0

    output = tmp_path / "batch_satanobf"
    runtimes = list(output.glob("_satanobf_vm2*.pyd")) or list(output.glob("_satanobf_vm2*.so"))
    assert len(runtimes) == 1
    namespace = runpy.run_path(str(output / "main.py"))
    assert namespace["RESULT"] == 42


def test_svm2_rejects_unsupported_pack_mode(tmp_path: Path):
    from satanobf.cli import main

    source = tmp_path / "input.py"
    source.write_text("VALUE = 42\n", encoding="utf-8")
    assert main([
        "obfuscate", str(source), "--runtime", "vm2", "--pack", "none",
        "-o", str(tmp_path / "dist")
    ]) == 2

def test_svm2_for_break_releases_iterator_before_skipping_else():
    program = compile_source("for item in range(3):\n    break\n")
    code = program["code"]
    cleanup_targets = [
        argument
        for opcode, argument in code
        if (opcode ^ program["opcode_key"]) == 14
        and isinstance(argument, int)
        and 0 <= argument < len(code)
        and (code[argument][0] ^ program["opcode_key"]) == 3
    ]
    assert cleanup_targets


def test_svm2_delete_uses_python_name_errors(tmp_path: Path, vm2_native_runtime):
    source = "def remove_unbound():\n    del missing\n"
    namespace = {"__name__": "__main__", "__file__": str(tmp_path / "delete.py")}
    vm2_native_runtime.run(create_vm2_payload(source), namespace)

    with pytest.raises(UnboundLocalError, match="missing"):
        namespace["remove_unbound"]()

    module_namespace = {
        "__name__": "__main__",
        "__file__": str(tmp_path / "delete_module.py"),
    }
    with pytest.raises(NameError, match="missing"):
        vm2_native_runtime.run(create_vm2_payload("del missing\n"), module_namespace)


def test_svm2_rejects_future_imports_instead_of_binding_them_as_names():
    with pytest.raises(VM2CompileError, match="Future imports are not supported"):
        compile_source("from __future__ import annotations\nVALUE = 1\n")


def test_svm2_rejects_python_compile_errors_before_emitting_bytecode():
    with pytest.raises(VM2CompileError, match="Unable to parse source"):
        compile_source("print(value=1, value=2)\n")



def test_svm2_supports_try_except_else_and_exception_binding(tmp_path: Path, vm2_native_runtime):
    source = """
try:
    result = 10 / 0
except ZeroDivisionError as error:
    caught = type(error).__name__
else:
    caught = "not caught"
"""
    namespace = {"__name__": "__main__", "__file__": str(tmp_path / "try.py")}
    vm2_native_runtime.run(create_vm2_payload(source), namespace)
    assert namespace["caught"] == "ZeroDivisionError"
    assert "error" not in namespace


def test_svm2_supports_multiple_exception_handlers_and_reraises_unmatched(tmp_path: Path, vm2_native_runtime):
    source = """
try:
    int("not a number")
except ZeroDivisionError:
    RESULT = "zero"
except ValueError as error:
    RESULT = str(error.__class__.__name__)
"""
    namespace = {"__name__": "__main__", "__file__": str(tmp_path / "handlers.py")}
    vm2_native_runtime.run(create_vm2_payload(source), namespace)
    assert namespace["RESULT"] == "ValueError"

    unmatched = "try:\n    raise ValueError('bad')\nexcept TypeError:\n    pass\n"
    namespace = {"__name__": "__main__", "__file__": str(tmp_path / "unmatched.py")}
    with pytest.raises(ValueError, match="bad"):
        vm2_native_runtime.run(create_vm2_payload(unmatched), namespace)


def test_svm2_supports_exception_handling_inside_a_loop(tmp_path: Path, vm2_native_runtime):
    source = """
values = []
for item in range(3):
    try:
        if item == 1:
            break
        values.append(item)
    except ValueError:
        values.append(99)
"""
    namespace = {"__name__": "__main__", "__file__": str(tmp_path / "loop_try.py")}
    vm2_native_runtime.run(create_vm2_payload(source), namespace)
    assert namespace["values"] == [0]


def test_svm2_supports_classes_methods_and_inheritance(tmp_path: Path, vm2_native_runtime):
    source = """
class Base:
    offset = 3
    def add(self, value):
        return self.offset + value

class Child(Base):
    offset = 5
    def multiply(self, value):
        return self.add(value) * 2

instance = Child()
RESULT = instance.multiply(4)
"""
    namespace = {"__name__": "__main__", "__file__": str(tmp_path / "classes.py")}
    vm2_native_runtime.run(create_vm2_payload(source), namespace)
    assert namespace["RESULT"] == 18
    assert namespace["Child"].__module__ == "__main__"


def test_svm2_class_body_can_read_previously_assigned_class_names(tmp_path: Path, vm2_native_runtime):
    source = """
class Settings:
    BASE = 20
    VALUE = BASE + 22
RESULT = Settings.VALUE
"""
    namespace = {"__name__": "__main__", "__file__": str(tmp_path / "class_scope.py")}
    vm2_native_runtime.run(create_vm2_payload(source), namespace)
    assert namespace["RESULT"] == 42


def test_svm2_rejects_try_finally_and_unsupported_class_features():
    with pytest.raises(VM2CompileError, match="try/finally"):
        compile_source("try:\n    value = 1\nfinally:\n    value = 2\n")
    with pytest.raises(VM2CompileError, match="Class decorators"):
        compile_source("@decorator\nclass Example:\n    pass\n")
    with pytest.raises(VM2CompileError, match="Zero-argument super"):
        compile_source("class Example:\n    def method(self):\n        return super()\n")



def test_svm2_loader_embeds_optional_ed25519_runtime_signature(tmp_path: Path):
    from satanobf.licensing import generate_keypair, sign_runtime_hash

    private_key = tmp_path / "runtime-private.pem"
    public_key_path = tmp_path / "runtime-public.pem"
    generate_keypair(private_key, public_key_path)
    digest = "a" * 64
    public_key, signature = sign_runtime_hash(digest, private_key)
    loader = render_vm2_loader(
        create_vm2_payload("RESULT = 42"),
        "_satanobf_vm2.pyd",
        digest,
        runtime_public_key=public_key,
        runtime_signature=signature,
    )
    assert "_sigkey.verify(" in loader
    assert "Ed25519PublicKey" in loader


def test_svm2_loader_rejects_incomplete_runtime_signature():
    with pytest.raises(ValueError, match="requires both"):
        render_vm2_loader(
            create_vm2_payload("RESULT = 42"),
            "_satanobf_vm2.pyd",
            "a" * 64,
            runtime_public_key=bytes((0,)) * 32,
        )



def test_svm2_loader_checks_ed25519_runtime_signature(
    tmp_path: Path, vm2_runtime_path: Path
):
    from cryptography.exceptions import InvalidSignature
    from satanobf.licensing import generate_keypair, sign_runtime_hash

    private_key = tmp_path / "runtime-private.pem"
    public_key = tmp_path / "runtime-public.pem"
    generate_keypair(private_key, public_key)
    runtime = _copy_vm2_runtime(vm2_runtime_path, tmp_path)
    digest = hashlib.sha256(runtime.read_bytes()).hexdigest()
    raw_public, signature = sign_runtime_hash(digest, private_key)
    payload = create_vm2_payload("RESULT = 42")

    loader = render_vm2_loader(
        payload, runtime.name, digest,
        runtime_public_key=raw_public, runtime_signature=signature,
    )
    script = tmp_path / "signed_svm2.py"
    script.write_text(loader, encoding="utf-8")
    namespace = {"__name__": "__main__", "__file__": str(script)}
    exec(compile(loader, str(script), "exec"), namespace)
    assert namespace["RESULT"] == 42

    invalid_signature = bytes((signature[0] ^ 1,)) + signature[1:]
    invalid_loader = render_vm2_loader(
        payload, runtime.name, digest,
        runtime_public_key=raw_public, runtime_signature=invalid_signature,
    )
    with pytest.raises(InvalidSignature):
        exec(compile(invalid_loader, str(script), "exec"), {
            "__name__": "__main__", "__file__": str(script),
        })


def test_svm2_loader_uses_argon2id_password_without_embedding_secret(
    tmp_path: Path, monkeypatch, vm2_runtime_path: Path, vm2_native_runtime
):
    secret = "a-long-test-secret-for-satanobf"
    monkeypatch.setenv("SATANOBF_TEST_SECRET", secret)
    runtime_path = _copy_vm2_runtime(vm2_runtime_path, tmp_path)
    payload = create_vm2_payload("VALUE = 40 + 2\n")
    import hashlib

    loader = render_vm2_loader(
        payload, runtime_path.name, hashlib.sha256(runtime_path.read_bytes()).hexdigest(),
        encryption_password=secret.encode("utf-8"),
        encryption_password_env="SATANOBF_TEST_SECRET",
    )
    assert secret not in loader
    script = tmp_path / "password_protected.py"
    script.write_text(loader, encoding="utf-8")
    namespace = {"__name__": "__main__", "__file__": str(script)}
    exec(compile(loader, str(script), "exec"), namespace)
    assert namespace["VALUE"] == 42

    monkeypatch.setenv("SATANOBF_TEST_SECRET", "wrong-secret")
    with pytest.raises(Exception):
        exec(compile(loader, str(script), "exec"), {
            "__name__": "__main__", "__file__": str(script),
        })
