#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <stdint.h>
#include <string.h>

/* Native launcher for marshalled CPython code objects. This uses CPython's
   own VM; it is not a custom instruction-set interpreter. */

static PyObject *derive_mask_block(PyObject *seed, uint64_t counter) {
    unsigned char counter_bytes[8];
    for (int i = 7; i >= 0; --i) {
        counter_bytes[i] = (unsigned char)(counter & 0xffu);
        counter >>= 8;
    }

    PyObject *hashlib = NULL;
    PyObject *blake2s = NULL;
    PyObject *args = NULL;
    PyObject *kwargs = NULL;
    PyObject *counter_obj = NULL;
    PyObject *digest_size = NULL;
    PyObject *hasher = NULL;
    PyObject *mask = NULL;

    counter_obj = PyBytes_FromStringAndSize((const char *)counter_bytes, 8);
    if (counter_obj == NULL) goto done;
    hashlib = PyImport_ImportModule("hashlib");
    if (hashlib == NULL) goto done;
    blake2s = PyObject_GetAttrString(hashlib, "blake2s");
    if (blake2s == NULL) goto done;
    args = PyTuple_Pack(1, counter_obj);
    if (args == NULL) goto done;
    kwargs = PyDict_New();
    if (kwargs == NULL) goto done;
    digest_size = PyLong_FromLong(32);
    if (digest_size == NULL) goto done;
    if (PyDict_SetItemString(kwargs, "key", seed) < 0) goto done;
    if (PyDict_SetItemString(kwargs, "digest_size", digest_size) < 0) goto done;
    hasher = PyObject_Call(blake2s, args, kwargs);
    if (hasher == NULL) goto done;
    mask = PyObject_CallMethod(hasher, "digest", NULL);

done:
    Py_XDECREF(digest_size);
    Py_XDECREF(hasher);
    Py_XDECREF(kwargs);
    Py_XDECREF(args);
    Py_XDECREF(blake2s);
    Py_XDECREF(hashlib);
    Py_XDECREF(counter_obj);
    return mask;
}

static PyObject *satanobf_vm_run(PyObject *self, PyObject *args) {
    PyObject *payload_obj = NULL;
    PyObject *seed_obj = NULL;
    PyObject *expected_digest_obj = NULL;
    PyObject *globals_obj = NULL;
    int compressed = 0;
    int xor_enabled = 0;

    if (!PyArg_ParseTuple(args, "OOOOpp:run",
                          &payload_obj, &seed_obj, &expected_digest_obj,
                          &globals_obj, &compressed, &xor_enabled)) {
        return NULL;
    }
    if (!PyBytes_Check(payload_obj) || !PyBytes_Check(seed_obj) ||
        !PyBytes_Check(expected_digest_obj) || !PyDict_Check(globals_obj)) {
        PyErr_SetString(PyExc_TypeError,
                        "run expects bytes payload/seed/digest and a globals dictionary");
        return NULL;
    }

    const Py_ssize_t payload_len = PyBytes_GET_SIZE(payload_obj);
    const char *payload_data = PyBytes_AS_STRING(payload_obj);
    const Py_ssize_t seed_len = PyBytes_GET_SIZE(seed_obj);
    const Py_ssize_t digest_len = PyBytes_GET_SIZE(expected_digest_obj);

    if (xor_enabled && seed_len != 32) {
        PyErr_SetString(PyExc_ValueError, "XOR VM payload requires a 32-byte seed");
        return NULL;
    }
    if (!xor_enabled && seed_len != 0) {
        PyErr_SetString(PyExc_ValueError, "Unexpected seed when XOR is disabled");
        return NULL;
    }
    if (digest_len != 0 && digest_len != 32) {
        PyErr_SetString(PyExc_ValueError, "SHA-256 integrity digest must be 32 bytes");
        return NULL;
    }

    PyObject *decrypted = PyBytes_FromStringAndSize(NULL, payload_len);
    if (decrypted == NULL) return NULL;
    unsigned char *output = (unsigned char *)PyBytes_AS_STRING(decrypted);

    if (!xor_enabled) {
        if (payload_len > 0) memcpy(output, payload_data, (size_t)payload_len);
    } else {
        Py_ssize_t offset = 0;
        uint64_t counter = 0;
        while (offset < payload_len) {
            PyObject *mask_obj = derive_mask_block(seed_obj, counter++);
            if (mask_obj == NULL) {
                Py_DECREF(decrypted);
                return NULL;
            }
            if (!PyBytes_Check(mask_obj) || PyBytes_GET_SIZE(mask_obj) != 32) {
                Py_DECREF(mask_obj);
                Py_DECREF(decrypted);
                PyErr_SetString(PyExc_RuntimeError, "BLAKE2s runtime returned an invalid mask");
                return NULL;
            }
            const unsigned char *mask = (const unsigned char *)PyBytes_AS_STRING(mask_obj);
            Py_ssize_t count = payload_len - offset;
            if (count > 32) count = 32;
            for (Py_ssize_t i = 0; i < count; ++i) {
                output[offset + i] = ((const unsigned char *)payload_data)[offset + i] ^ mask[i];
            }
            offset += count;
            Py_DECREF(mask_obj);
        }
    }

    PyObject *plain = decrypted;
    if (compressed) {
        PyObject *zlib = PyImport_ImportModule("zlib");
        if (zlib == NULL) {
            Py_DECREF(decrypted);
            return NULL;
        }
        PyObject *decompress = PyObject_GetAttrString(zlib, "decompress");
        Py_DECREF(zlib);
        if (decompress == NULL) {
            Py_DECREF(decrypted);
            return NULL;
        }
        plain = PyObject_CallFunctionObjArgs(decompress, decrypted, NULL);
        Py_DECREF(decompress);
        Py_DECREF(decrypted);
        if (plain == NULL) return NULL;
    }

    if (digest_len == 32) {
        PyObject *hashlib = PyImport_ImportModule("hashlib");
        if (hashlib == NULL) {
            Py_DECREF(plain);
            return NULL;
        }
        PyObject *sha256 = PyObject_GetAttrString(hashlib, "sha256");
        Py_DECREF(hashlib);
        if (sha256 == NULL) {
            Py_DECREF(plain);
            return NULL;
        }
        PyObject *hash_obj = PyObject_CallFunctionObjArgs(sha256, plain, NULL);
        Py_DECREF(sha256);
        if (hash_obj == NULL) {
            Py_DECREF(plain);
            return NULL;
        }
        PyObject *actual_digest = PyObject_CallMethod(hash_obj, "digest", NULL);
        Py_DECREF(hash_obj);
        if (actual_digest == NULL) {
            Py_DECREF(plain);
            return NULL;
        }
        int matches = PyObject_RichCompareBool(actual_digest, expected_digest_obj, Py_EQ);
        Py_DECREF(actual_digest);
        if (matches < 0) {
            Py_DECREF(plain);
            return NULL;
        }
        if (!matches) {
            Py_DECREF(plain);
            PyErr_SetString(PyExc_RuntimeError,
                            "SATANOBF anti-tamper check failed: payload was changed or corrupted");
            return NULL;
        }
    }

    PyObject *marshal = PyImport_ImportModule("marshal");
    if (marshal == NULL) {
        Py_DECREF(plain);
        return NULL;
    }
    PyObject *loads = PyObject_GetAttrString(marshal, "loads");
    Py_DECREF(marshal);
    if (loads == NULL) {
        Py_DECREF(plain);
        return NULL;
    }
    PyObject *code = PyObject_CallFunctionObjArgs(loads, plain, NULL);
    Py_DECREF(loads);
    Py_DECREF(plain);
    if (code == NULL) return NULL;

    if (!PyCode_Check(code)) {
        Py_DECREF(code);
        PyErr_SetString(PyExc_TypeError, "VM payload does not contain a CPython code object");
        return NULL;
    }

    PyObject *result = PyEval_EvalCode(code, globals_obj, globals_obj);
    Py_DECREF(code);
    return result;
}

static PyMethodDef SatanObfVMMethods[] = {
    {"run", satanobf_vm_run, METH_VARARGS,
     "Verify, decode, unpack, and execute a CPython code object."},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef SatanObfVMModule = {
    PyModuleDef_HEAD_INIT,
    "_satanobf_vm",
    "SATANOBF native CPython-VM launcher.",
    -1,
    SatanObfVMMethods
};

PyMODINIT_FUNC PyInit__satanobf_vm(void) {
    return PyModule_Create(&SatanObfVMModule);
}
