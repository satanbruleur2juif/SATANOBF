#define PY_SSIZE_T_CLEAN
#include <Python.h>

/* Native byte-wise XOR primitive. The Python facade derives the per-literal mask. */
static PyObject *satanobf_xor_bytes(PyObject *self, PyObject *args) {
    PyObject *data_object = NULL;
    PyObject *mask_object = NULL;
    Py_buffer data_view;
    Py_buffer mask_view;
    PyObject *result = NULL;

    if (!PyArg_ParseTuple(args, "OO:xor_bytes", &data_object, &mask_object)) {
        return NULL;
    }
    if (PyObject_GetBuffer(data_object, &data_view, PyBUF_SIMPLE) < 0) {
        return NULL;
    }
    if (PyObject_GetBuffer(mask_object, &mask_view, PyBUF_SIMPLE) < 0) {
        PyBuffer_Release(&data_view);
        return NULL;
    }
    if (data_view.len != mask_view.len) {
        PyErr_SetString(PyExc_ValueError, "Data and XOR mask must have equal lengths");
        PyBuffer_Release(&mask_view);
        PyBuffer_Release(&data_view);
        return NULL;
    }

    result = PyBytes_FromStringAndSize(NULL, data_view.len);
    if (result != NULL) {
        const unsigned char *data = (const unsigned char *)data_view.buf;
        const unsigned char *mask = (const unsigned char *)mask_view.buf;
        unsigned char *output = (unsigned char *)PyBytes_AS_STRING(result);
        for (Py_ssize_t index = 0; index < data_view.len; index++) {
            output[index] = (unsigned char)(data[index] ^ mask[index]);
        }
    }

    PyBuffer_Release(&mask_view);
    PyBuffer_Release(&data_view);
    return result;
}

static PyMethodDef SatanObfMethods[] = {
    {"xor_bytes", satanobf_xor_bytes, METH_VARARGS,
     "XOR a byte buffer with a same-length derived mask."},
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
