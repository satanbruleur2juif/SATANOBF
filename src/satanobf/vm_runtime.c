#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <frameobject.h>
#include <stdint.h>
#include <string.h>

/* SATANOBF v1 binary runtime. This delegates execution to CPython's VM. */
#define SOBF_MAGIC "SOBFXOR2"
#define SOBF_MAGIC_SIZE 8
#define SOBF_PREFIX_SIZE 89
#define SOBF_TAG_SIZE 32
#define SOBF_HEADER_SIZE 121
#define SOBF_FLAG_XOR 0x01
#define SOBF_FLAG_ZLIB 0x02
#define SOBF_FLAG_INTEGRITY 0x04
#define SOBF_MAX_BLOB_SIZE (64LL * 1024LL * 1024LL + SOBF_HEADER_SIZE)
#define SOBF_MAX_PLAIN_SIZE (128LL * 1024LL * 1024LL)

static int all_zero(const unsigned char *data, Py_ssize_t length) {
    for (Py_ssize_t i = 0; i < length; ++i) {
        if (data[i] != 0) return 0;
    }
    return 1;
}

static PyObject *blake2s_digest(PyObject *key, PyObject *data) {
    PyObject *hashlib = NULL, *function = NULL, *args = NULL;
    PyObject *kwargs = NULL, *digest_size = NULL, *hash_object = NULL;
    PyObject *digest = NULL;

    hashlib = PyImport_ImportModule("hashlib");
    if (hashlib == NULL) goto done;
    function = PyObject_GetAttrString(hashlib, "blake2s");
    if (function == NULL) goto done;
    args = PyTuple_Pack(1, data);
    if (args == NULL) goto done;
    kwargs = PyDict_New();
    if (kwargs == NULL) goto done;
    digest_size = PyLong_FromLong(32);
    if (digest_size == NULL) goto done;
    if (PyDict_SetItemString(kwargs, "key", key) < 0) goto done;
    if (PyDict_SetItemString(kwargs, "digest_size", digest_size) < 0) goto done;
    hash_object = PyObject_Call(function, args, kwargs);
    if (hash_object == NULL) goto done;
    digest = PyObject_CallMethod(hash_object, "digest", NULL);

done:
    Py_XDECREF(hash_object);
    Py_XDECREF(digest_size);
    Py_XDECREF(kwargs);
    Py_XDECREF(args);
    Py_XDECREF(function);
    Py_XDECREF(hashlib);
    return digest;
}

static PyObject *make_nonce_input(const char *label, Py_ssize_t label_len,
                                  const unsigned char *nonce) {
    PyObject *result = PyBytes_FromStringAndSize(NULL, label_len + 16);
    if (result == NULL) return NULL;
    char *buffer = PyBytes_AS_STRING(result);
    memcpy(buffer, label, (size_t)label_len);
    memcpy(buffer + label_len, nonce, 16);
    return result;
}

static PyObject *make_block_input(
    const unsigned char *nonce, uint64_t payload_length, uint64_t counter
) {
    static const char label[] = "SATANOBF/v2/block/";
    unsigned char length_bytes[8];
    unsigned char counter_bytes[8];
    for (int i = 7; i >= 0; --i) {
        length_bytes[i] = (unsigned char)(payload_length & 0xffu);
        payload_length >>= 8;
        counter_bytes[i] = (unsigned char)(counter & 0xffu);
        counter >>= 8;
    }
    const Py_ssize_t label_len = (Py_ssize_t)(sizeof(label) - 1);
    PyObject *result = PyBytes_FromStringAndSize(NULL, label_len + 16 + 8 + 8);
    if (result == NULL) return NULL;
    char *buffer = PyBytes_AS_STRING(result);
    memcpy(buffer, label, (size_t)label_len);
    memcpy(buffer + label_len, nonce, 16);
    memcpy(buffer + label_len + 16, length_bytes, 8);
    memcpy(buffer + label_len + 24, counter_bytes, 8);
    return result;
}

static int compare_digest(PyObject *left, PyObject *right) {
    PyObject *hmac_module = PyImport_ImportModule("hmac");
    if (hmac_module == NULL) return -1;
    PyObject *compare = PyObject_GetAttrString(hmac_module, "compare_digest");
    Py_DECREF(hmac_module);
    if (compare == NULL) return -1;
    PyObject *args = PyTuple_Pack(2, left, right);
    if (args == NULL) {
        Py_DECREF(compare);
        return -1;
    }
    PyObject *result = PyObject_CallObject(compare, args);
    Py_DECREF(args);
    Py_DECREF(compare);
    if (result == NULL) return -1;
    int truth = PyObject_IsTrue(result);
    Py_DECREF(result);
    return truth;
}

static int has_empty_bytes_attr(PyObject *object, const char *name) {
    PyObject *value = PyObject_GetAttrString(object, name);
    if (value == NULL) return -1;
    int empty = PyBytes_Check(value) && PyBytes_GET_SIZE(value) == 0;
    Py_DECREF(value);
    return empty;
}

static PyObject *satanobf_execute_payload(
    PyObject *name_obj, PyObject *file_obj, PyObject *blob_obj, PyObject *globals_obj) {
    if (!PyUnicode_Check(name_obj) || !PyUnicode_Check(file_obj) ||
        !PyBytes_Check(blob_obj) || !PyDict_Check(globals_obj)) {
        PyErr_SetString(PyExc_TypeError,
                        "__satanobf__ expects (str name, str file, bytes blob, dict globals)");
        return NULL;
    }

    const Py_ssize_t blob_len = PyBytes_GET_SIZE(blob_obj);
    const unsigned char *blob = (const unsigned char *)PyBytes_AS_STRING(blob_obj);
    if (blob_len < SOBF_HEADER_SIZE || blob_len > SOBF_MAX_BLOB_SIZE) {
        PyErr_SetString(PyExc_ValueError, "Invalid SATANOBF payload size");
        return NULL;
    }
    if (memcmp(blob, SOBF_MAGIC, SOBF_MAGIC_SIZE) != 0) {
        PyErr_SetString(PyExc_ValueError, "Unsupported SATANOBF payload magic/version");
        return NULL;
    }

    const unsigned char flags = blob[8];
    if ((flags & (unsigned char)~0x07u) != 0) {
        PyErr_SetString(PyExc_ValueError, "Unsupported SATANOBF payload flags");
        return NULL;
    }
    const int xor_enabled = (flags & SOBF_FLAG_XOR) != 0;
    const int compressed = (flags & SOBF_FLAG_ZLIB) != 0;
    const int integrity_enabled = (flags & SOBF_FLAG_INTEGRITY) != 0;
    const unsigned char *nonce = blob + 9;
    const unsigned char *seed_bytes = blob + 25;
    const unsigned char *expected_digest = blob + 57;
    const unsigned char *expected_tag = blob + SOBF_PREFIX_SIZE;
    const unsigned char *ciphertext = blob + SOBF_HEADER_SIZE;
    const Py_ssize_t ciphertext_len = blob_len - SOBF_HEADER_SIZE;

    if (!integrity_enabled &&
        (!all_zero(expected_digest, 32) || !all_zero(expected_tag, SOBF_TAG_SIZE))) {
        PyErr_SetString(PyExc_ValueError, "Unexpected integrity data in SATANOBF payload");
        return NULL;
    }
    if (integrity_enabled && all_zero(expected_digest, 32)) {
        PyErr_SetString(PyExc_ValueError, "SATANOBF integrity digest is missing");
        return NULL;
    }

    PyObject *seed_obj = PyBytes_FromStringAndSize((const char *)seed_bytes, 32);
    PyObject *nonce_obj = PyBytes_FromStringAndSize((const char *)nonce, 16);
    if (seed_obj == NULL || nonce_obj == NULL) {
        Py_XDECREF(seed_obj);
        Py_XDECREF(nonce_obj);
        return NULL;
    }

    if (integrity_enabled) {
        static const char auth_label[] = "SATANOBF/v2/auth/";
        PyObject *auth_input = make_nonce_input(
            auth_label, (Py_ssize_t)(sizeof(auth_label) - 1), nonce);
        PyObject *auth_key = auth_input ? blake2s_digest(seed_obj, auth_input) : NULL;
        Py_XDECREF(auth_input);
        if (auth_key == NULL) {
            Py_DECREF(seed_obj);
            Py_DECREF(nonce_obj);
            return NULL;
        }

        PyObject *tag_input = PyBytes_FromStringAndSize(
            NULL, SOBF_PREFIX_SIZE + ciphertext_len);
        if (tag_input == NULL) {
            Py_DECREF(auth_key);
            Py_DECREF(seed_obj);
            Py_DECREF(nonce_obj);
            return NULL;
        }
        char *tag_buffer = PyBytes_AS_STRING(tag_input);
        memcpy(tag_buffer, blob, SOBF_PREFIX_SIZE);
        if (ciphertext_len > 0) {
            memcpy(tag_buffer + SOBF_PREFIX_SIZE, ciphertext, (size_t)ciphertext_len);
        }
        PyObject *actual_tag = blake2s_digest(auth_key, tag_input);
        Py_DECREF(tag_input);
        Py_DECREF(auth_key);
        if (actual_tag == NULL) {
            Py_DECREF(seed_obj);
            Py_DECREF(nonce_obj);
            return NULL;
        }
        PyObject *expected_tag_obj = PyBytes_FromStringAndSize(
            (const char *)expected_tag, SOBF_TAG_SIZE);
        if (expected_tag_obj == NULL) {
            Py_DECREF(actual_tag);
            Py_DECREF(seed_obj);
            Py_DECREF(nonce_obj);
            return NULL;
        }
        int tag_matches = compare_digest(actual_tag, expected_tag_obj);
        Py_DECREF(actual_tag);
        Py_DECREF(expected_tag_obj);
        if (tag_matches < 0) {
            Py_DECREF(seed_obj);
            Py_DECREF(nonce_obj);
            return NULL;
        }
        if (!tag_matches) {
            Py_DECREF(seed_obj);
            Py_DECREF(nonce_obj);
            PyErr_SetString(PyExc_RuntimeError,
                            "SATANOBF payload integrity check failed");
            return NULL;
        }
    }

    PyObject *decrypted = PyBytes_FromStringAndSize(NULL, ciphertext_len);
    if (decrypted == NULL) {
        Py_DECREF(seed_obj);
        Py_DECREF(nonce_obj);
        return NULL;
    }
    unsigned char *output = (unsigned char *)PyBytes_AS_STRING(decrypted);

    if (xor_enabled) {
        static const char stream_label[] = "SATANOBF/v2/stream/";
        PyObject *stream_input = make_nonce_input(
            stream_label, (Py_ssize_t)(sizeof(stream_label) - 1), nonce);
        PyObject *stream_key = stream_input ? blake2s_digest(seed_obj, stream_input) : NULL;
        Py_XDECREF(stream_input);
        if (stream_key == NULL) {
            Py_DECREF(decrypted);
            Py_DECREF(seed_obj);
            Py_DECREF(nonce_obj);
            return NULL;
        }

        Py_ssize_t offset = 0;
        uint64_t counter = 0;
        while (offset < ciphertext_len) {
            PyObject *block_input = make_block_input(nonce, (uint64_t)ciphertext_len, counter);
            PyObject *mask_obj = block_input ? blake2s_digest(stream_key, block_input) : NULL;
            Py_XDECREF(block_input);
            if (mask_obj == NULL) {
                Py_DECREF(stream_key);
                Py_DECREF(decrypted);
                Py_DECREF(seed_obj);
                Py_DECREF(nonce_obj);
                return NULL;
            }
            if (!PyBytes_Check(mask_obj) || PyBytes_GET_SIZE(mask_obj) != 32) {
                Py_DECREF(mask_obj);
                Py_DECREF(stream_key);
                Py_DECREF(decrypted);
                Py_DECREF(seed_obj);
                Py_DECREF(nonce_obj);
                PyErr_SetString(PyExc_RuntimeError, "Invalid SATANOBF keystream block");
                return NULL;
            }
            const unsigned char *mask =
                (const unsigned char *)PyBytes_AS_STRING(mask_obj);
            Py_ssize_t count = ciphertext_len - offset;
            if (count > 32) count = 32;
            for (Py_ssize_t i = 0; i < count; ++i) {
                output[offset + i] = ciphertext[offset + i] ^ mask[i];
            }
            offset += count;
            Py_DECREF(mask_obj);
            if (counter == UINT64_MAX && offset < ciphertext_len) {
                Py_DECREF(stream_key);
                Py_DECREF(decrypted);
                Py_DECREF(seed_obj);
                Py_DECREF(nonce_obj);
                PyErr_SetString(PyExc_OverflowError, "SATANOBF keystream counter overflow");
                return NULL;
            }
            counter++;
        }
        Py_DECREF(stream_key);
    } else if (ciphertext_len > 0) {
        memcpy(output, ciphertext, (size_t)ciphertext_len);
    }

    Py_DECREF(seed_obj);
    Py_DECREF(nonce_obj);

    PyObject *plain = NULL;
    if (compressed) {
        PyObject *zlib = PyImport_ImportModule("zlib");
        if (zlib == NULL) {
            Py_DECREF(decrypted);
            return NULL;
        }
        PyObject *factory = PyObject_GetAttrString(zlib, "decompressobj");
        Py_DECREF(zlib);
        if (factory == NULL) {
            Py_DECREF(decrypted);
            return NULL;
        }
        PyObject *decompressor = PyObject_CallNoArgs(factory);
        Py_DECREF(factory);
        if (decompressor == NULL) {
            Py_DECREF(decrypted);
            return NULL;
        }
        plain = PyObject_CallMethod(
            decompressor, "decompress", "On",
            decrypted, (Py_ssize_t)(SOBF_MAX_PLAIN_SIZE + 1));
        Py_DECREF(decrypted);
        if (plain == NULL) {
            Py_DECREF(decompressor);
            return NULL;
        }
        PyObject *eof_object = PyObject_GetAttrString(decompressor, "eof");
        int eof = eof_object ? PyObject_IsTrue(eof_object) : -1;
        Py_XDECREF(eof_object);
        int tail_empty = has_empty_bytes_attr(decompressor, "unconsumed_tail");
        int unused_empty = has_empty_bytes_attr(decompressor, "unused_data");
        Py_DECREF(decompressor);
        if (eof < 0 || tail_empty < 0 || unused_empty < 0) {
            Py_DECREF(plain);
            return NULL;
        }
        if (PyBytes_GET_SIZE(plain) > SOBF_MAX_PLAIN_SIZE ||
            !eof || !tail_empty || !unused_empty) {
            Py_DECREF(plain);
            PyErr_SetString(PyExc_ValueError,
                            "SATANOBF compressed payload is invalid or exceeds the unpacked size limit");
            return NULL;
        }
    } else {
        plain = decrypted;
        if (PyBytes_GET_SIZE(plain) > SOBF_MAX_PLAIN_SIZE) {
            Py_DECREF(plain);
            PyErr_SetString(PyExc_ValueError, "SATANOBF unpacked payload exceeds the size limit");
            return NULL;
        }
    }

    if (integrity_enabled) {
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
        PyObject *hash_object = PyObject_CallFunctionObjArgs(sha256, plain, NULL);
        Py_DECREF(sha256);
        if (hash_object == NULL) {
            Py_DECREF(plain);
            return NULL;
        }
        PyObject *actual_digest = PyObject_CallMethod(hash_object, "digest", NULL);
        Py_DECREF(hash_object);
        if (actual_digest == NULL) {
            Py_DECREF(plain);
            return NULL;
        }
        PyObject *expected_digest_obj = PyBytes_FromStringAndSize(
            (const char *)expected_digest, 32);
        if (expected_digest_obj == NULL) {
            Py_DECREF(actual_digest);
            Py_DECREF(plain);
            return NULL;
        }
        int digest_matches = compare_digest(actual_digest, expected_digest_obj);
        Py_DECREF(actual_digest);
        Py_DECREF(expected_digest_obj);
        if (digest_matches < 0) {
            Py_DECREF(plain);
            return NULL;
        }
        if (!digest_matches) {
            Py_DECREF(plain);
            PyErr_SetString(PyExc_RuntimeError,
                            "SATANOBF payload digest verification failed");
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
        PyErr_SetString(PyExc_TypeError,
                        "SATANOBF payload does not contain a CPython code object");
        return NULL;
    }

    PyObject *result = PyEval_EvalCode(code, globals_obj, globals_obj);
    Py_DECREF(code);
    return result;
}

static PyObject *satanobf_current_globals(void) {
    PyFrameObject *frame = PyEval_GetFrame();
    if (frame == NULL) {
        PyErr_SetString(PyExc_RuntimeError, "SATANOBF could not access the loader frame");
        return NULL;
    }
#if PY_VERSION_HEX >= 0x030B0000
    return PyFrame_GetGlobals(frame);
#else
    return PyObject_GetAttrString((PyObject *)frame, "f_globals");
#endif
}

static PyObject *satanobf_execute(PyObject *args) {
    PyObject *name_obj = NULL, *file_obj = NULL, *blob_obj = NULL, *globals_obj = NULL;
    Py_ssize_t argc = PyTuple_Size(args);
    if (argc == 3) {
        if (!PyArg_ParseTuple(args, "OOO:__satanobf__",
                              &name_obj, &file_obj, &blob_obj)) {
            return NULL;
        }
        globals_obj = satanobf_current_globals();
        if (globals_obj == NULL) return NULL;
        PyObject *result = satanobf_execute_payload(
            name_obj, file_obj, blob_obj, globals_obj);
        Py_DECREF(globals_obj);
        return result;
    }
    if (argc == 4) {
        if (!PyArg_ParseTuple(args, "OOOO:__satanobf__",
                              &name_obj, &file_obj, &blob_obj, &globals_obj)) {
            return NULL;
        }
        return satanobf_execute_payload(
            name_obj, file_obj, blob_obj, globals_obj);
    }
    PyErr_SetString(PyExc_TypeError,
                    "__satanobf__ expects three arguments (name, file, blob)");
    return NULL;
}

static PyObject *satanobf_vm_run(PyObject *self, PyObject *args) {
    (void)self;
    return satanobf_execute(args);
}


static PyObject *satanobf_exec_marshaled(PyObject *self, PyObject *args) {
    (void)self;
    PyObject *name_obj = NULL, *file_obj = NULL, *plain_obj = NULL;
    if (!PyArg_ParseTuple(args, "OOO:__satanobf_exec__",
                          &name_obj, &file_obj, &plain_obj)) {
        return NULL;
    }
    if (!PyUnicode_Check(name_obj) || !PyUnicode_Check(file_obj) ||
        !PyBytes_Check(plain_obj)) {
        PyErr_SetString(PyExc_TypeError,
                        "__satanobf_exec__ expects (str name, str file, bytes code)");
        return NULL;
    }
    if (PyBytes_GET_SIZE(plain_obj) > SOBF_MAX_PLAIN_SIZE) {
        PyErr_SetString(PyExc_ValueError, "SATANOBF code object exceeds the size limit");
        return NULL;
    }

    PyObject *globals_obj = satanobf_current_globals();
    if (globals_obj == NULL) return NULL;

    PyObject *marshal = PyImport_ImportModule("marshal");
    if (marshal == NULL) {
        Py_DECREF(globals_obj);
        return NULL;
    }
    PyObject *loads = PyObject_GetAttrString(marshal, "loads");
    Py_DECREF(marshal);
    if (loads == NULL) {
        Py_DECREF(globals_obj);
        return NULL;
    }
    PyObject *code = PyObject_CallFunctionObjArgs(loads, plain_obj, NULL);
    Py_DECREF(loads);
    if (code == NULL) {
        Py_DECREF(globals_obj);
        return NULL;
    }
    if (!PyCode_Check(code)) {
        Py_DECREF(code);
        Py_DECREF(globals_obj);
        PyErr_SetString(PyExc_TypeError,
                        "SATANOBF payload does not contain a CPython code object");
        return NULL;
    }

    PyObject *result = PyEval_EvalCode(code, globals_obj, globals_obj);
    Py_DECREF(code);
    Py_DECREF(globals_obj);
    return result;
}

static PyMethodDef SatanObfVMMethods[] = {
    {"__satanobf_exec__", satanobf_exec_marshaled, METH_VARARGS,
     "Execute an authenticated, already-decrypted SATANOBF code object."},
    {"__satanobf__", satanobf_vm_run, METH_VARARGS,
     "Verify, decode, unpack, and execute a SATANOBF binary payload."},
    {"run", satanobf_vm_run, METH_VARARGS,
     "Compatibility alias for __satanobf__."},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef SatanObfVMModule = {
    PyModuleDef_HEAD_INIT,
    "_satanobf_vm",
    "SATANOBF native CPython runtime.",
    -1,
    SatanObfVMMethods
};

PyMODINIT_FUNC PyInit__satanobf_vm(void) {
    PyObject *module = PyModule_Create(&SatanObfVMModule);
    if (module == NULL) return NULL;
    if (PyModule_AddIntConstant(module, "SOBF_XOR_FORMAT_VERSION", 2) < 0 ||
        PyModule_AddStringConstant(
            module, "__satanobf_xor_format_marker__", "SOBF_XOR_FORMAT_VERSION=2"
        ) < 0) {
        Py_DECREF(module);
        return NULL;
    }
    return module;
}
