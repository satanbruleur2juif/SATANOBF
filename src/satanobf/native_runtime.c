#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <string.h>

/* Small native XOR primitive used by the optional SATANOBF runtime. */
static PyObject *satanobf_xor_bytes(PyObject *self, PyObject *args) {
    PyObject *data_object = NULL;
    PyObject *keys_object = NULL;
    Py_buffer view;
    PyObject *keys = NULL;
    PyObject *result = NULL;

    if (!PyArg_ParseTuple(args, "OO:xor_bytes", &data_object, &keys_object)) {
        return NULL;
    }
    if (PyObject_GetBuffer(data_object, &view, PyBUF_SIMPLE) < 0) {
        return NULL;
    }
    keys = PySequence_Fast(keys_object, "keys must be a sequence of integers");
    if (keys == NULL) {
        PyBuffer_Release(&view);
        return NULL;
    }

    result = PyBytes_FromStringAndSize(NULL, view.len);
    if (result == NULL) {
        Py_DECREF(keys);
        PyBuffer_Release(&view);
        return NULL;
    }

    char *output = PyBytes_AS_STRING(result);
    if (view.len > 0) {
        memcpy(output, view.buf, (size_t)view.len);
    }

    const Py_ssize_t key_count = PySequence_Fast_GET_SIZE(keys);
    for (Py_ssize_t key_index = 0; key_index < key_count; key_index++) {
        PyObject *key_object = PySequence_Fast_GET_ITEM(keys, key_index);
        long key = PyLong_AsLong(key_object);
        if (key == -1 && PyErr_Occurred()) {
            Py_DECREF(result);
            Py_DECREF(keys);
            PyBuffer_Release(&view);
            return NULL;
        }
        if (key < 0 || key > 255) {
            PyErr_SetString(PyExc_ValueError, "XOR keys must be in the range 0..255");
            Py_DECREF(result);
            Py_DECREF(keys);
            PyBuffer_Release(&view);
            return NULL;
        }
        for (Py_ssize_t index = 0; index < view.len; index++) {
            output[index] ^= (unsigned char)key;
        }
    }

    Py_DECREF(keys);
    PyBuffer_Release(&view);
    return result;
}

static PyMethodDef SatanObfMethods[] = {
    {"xor_bytes", satanobf_xor_bytes, METH_VARARGS,
     "Decode bytes using one or more XOR rounds."},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef satanobfmodule = {
    PyModuleDef_HEAD_INIT,
    "_satanobf_runtime",
    "SATANOBF optional native runtime extension.",
    -1,
    SatanObfMethods
};

PyMODINIT_FUNC PyInit__satanobf_runtime(void) {
    return PyModule_Create(&satanobfmodule);
}
