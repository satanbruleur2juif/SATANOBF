#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <stdint.h>
#include <string.h>

#define SOBF2_MAGIC "SOBF2VM!"
#define SOBF2_MAGIC_SIZE 8
#define SOBF2_MAX_BLOB (16LL * 1024LL * 1024LL)
#define SOBF2_MAX_PLAIN (64LL * 1024LL * 1024LL)
#define SOBF2_MAX_INSTRUCTIONS 1000000LL
#define SOBF2_MAX_EXCEPTION_DEPTH 128

typedef struct {
    PyObject_HEAD
    PyObject *program;
    PyObject *globals;
} VM2Function;

typedef struct {
    Py_ssize_t target;
    Py_ssize_t stack_depth;
} VM2ExceptionHandler;

static PyTypeObject VM2FunctionType = { PyVarObject_HEAD_INIT(NULL, 0) };

static Py_tss_t VM2RecursionDepth = Py_tss_NEEDS_INIT;

static PyObject *stack_pop(PyObject *stack) {
    Py_ssize_t size = PyList_GET_SIZE(stack);
    if (size <= 0) {
        PyErr_SetString(PyExc_RuntimeError, "SVM2 stack underflow");
        return NULL;
    }
    PyObject *value = PyList_GET_ITEM(stack, size - 1);
    Py_INCREF(value);
    if (PySequence_DelItem(stack, size - 1) < 0) {
        Py_DECREF(value);
        return NULL;
    }
    return value;
}

static int stack_push(PyObject *stack, PyObject *value) {
    if (value == NULL) return -1;
    int result = PyList_Append(stack, value);
    Py_DECREF(value);
    return result;
}

static int stack_push_ref(PyObject *stack, PyObject *value) {
    Py_INCREF(value);
    return stack_push(stack, value);
}

static const char *as_utf8(PyObject *value, const char *description) {
    if (!PyUnicode_Check(value)) {
        PyErr_Format(PyExc_TypeError, "SVM2 %s must be a string", description);
        return NULL;
    }
    return PyUnicode_AsUTF8(value);
}

static PyObject *load_name(
    PyObject *locals,
    PyObject *globals,
    PyObject *name,
    PyObject *local_names,
    int class_scope
) {
    const char *text = as_utf8(name, "name");
    if (text == NULL) return NULL;
    PyObject *value = PyDict_GetItemWithError(locals, name);
    if (value == NULL && PyErr_Occurred()) return NULL;
    if (value == NULL) {
        int is_local = local_names ? PySequence_Contains(local_names, name) : 0;
        if (is_local < 0) return NULL;
        if (is_local && !class_scope) {
            PyErr_Format(PyExc_UnboundLocalError,
                         "cannot access local variable '%U' where it is not associated with a value",
                         name);
            return NULL;
        }
        value = PyDict_GetItemWithError(globals, name);
        if (value == NULL && PyErr_Occurred()) return NULL;
    }
    if (value == NULL) {
        value = PyDict_GetItemString(PyEval_GetBuiltins(), text);
    }
    if (value == NULL) {
        PyErr_Format(PyExc_NameError, "name '%U' is not defined", name);
        return NULL;
    }
    Py_INCREF(value);
    return value;
}

static PyObject *binary_operation(const char *operation, PyObject *left, PyObject *right) {
    if (strcmp(operation, "Add") == 0) return PyNumber_Add(left, right);
    if (strcmp(operation, "Sub") == 0) return PyNumber_Subtract(left, right);
    if (strcmp(operation, "Mult") == 0) return PyNumber_Multiply(left, right);
    if (strcmp(operation, "Div") == 0) return PyNumber_TrueDivide(left, right);
    if (strcmp(operation, "FloorDiv") == 0) return PyNumber_FloorDivide(left, right);
    if (strcmp(operation, "Mod") == 0) return PyNumber_Remainder(left, right);
    if (strcmp(operation, "Pow") == 0) return PyNumber_Power(left, right, Py_None);
    if (strcmp(operation, "BitAnd") == 0) return PyNumber_And(left, right);
    if (strcmp(operation, "BitOr") == 0) return PyNumber_Or(left, right);
    if (strcmp(operation, "BitXor") == 0) return PyNumber_Xor(left, right);
    if (strcmp(operation, "LShift") == 0) return PyNumber_Lshift(left, right);
    if (strcmp(operation, "RShift") == 0) return PyNumber_Rshift(left, right);
    if (strcmp(operation, "MatMult") == 0) return PyNumber_MatrixMultiply(left, right);
    PyErr_Format(PyExc_ValueError, "Unknown SVM2 binary operator: %s", operation);
    return NULL;
}

static PyObject *unary_operation(const char *operation, PyObject *value) {
    if (strcmp(operation, "UAdd") == 0) return PyNumber_Positive(value);
    if (strcmp(operation, "USub") == 0) return PyNumber_Negative(value);
    if (strcmp(operation, "Invert") == 0) return PyNumber_Invert(value);
    if (strcmp(operation, "Not") == 0) {
        int truth = PyObject_IsTrue(value);
        if (truth < 0) return NULL;
        return PyBool_FromLong(!truth);
    }
    PyErr_Format(PyExc_ValueError, "Unknown SVM2 unary operator: %s", operation);
    return NULL;
}

static PyObject *compare_operation(const char *operation, PyObject *left, PyObject *right) {
    int result;
    if (strcmp(operation, "Eq") == 0) return PyObject_RichCompare(left, right, Py_EQ);
    if (strcmp(operation, "NotEq") == 0) return PyObject_RichCompare(left, right, Py_NE);
    if (strcmp(operation, "Lt") == 0) return PyObject_RichCompare(left, right, Py_LT);
    if (strcmp(operation, "LtE") == 0) return PyObject_RichCompare(left, right, Py_LE);
    if (strcmp(operation, "Gt") == 0) return PyObject_RichCompare(left, right, Py_GT);
    if (strcmp(operation, "GtE") == 0) return PyObject_RichCompare(left, right, Py_GE);
    if (strcmp(operation, "Is") == 0) return PyBool_FromLong(left == right);
    if (strcmp(operation, "IsNot") == 0) return PyBool_FromLong(left != right);
    if (strcmp(operation, "In") == 0 || strcmp(operation, "NotIn") == 0) {
        result = PySequence_Contains(right, left);
        if (result < 0) return NULL;
        if (strcmp(operation, "NotIn") == 0) result = !result;
        return PyBool_FromLong(result);
    }
    PyErr_Format(PyExc_ValueError, "Unknown SVM2 comparison operator: %s", operation);
    return NULL;
}

static int has_empty_bytes_attr(PyObject *object, const char *name) {
    PyObject *value = PyObject_GetAttrString(object, name);
    if (value == NULL) return -1;
    int empty = PyBytes_Check(value) && PyBytes_GET_SIZE(value) == 0;
    Py_DECREF(value);
    return empty;
}

static PyObject *decode_constant(PyObject *value) {
    if (PyDict_Check(value)) {
        PyObject *hex_value = PyDict_GetItemString(value, "$bytes");
        if (hex_value != NULL) {
            return PyObject_CallMethod((PyObject *)&PyBytes_Type, "fromhex", "O", hex_value);
        }
    }
    Py_INCREF(value);
    return value;
}

static int vm2_run_program(PyObject *program, PyObject *globals, PyObject *locals, PyObject **return_value);

static PyObject *vm2_function_descr_get(PyObject *function, PyObject *instance, PyObject *owner) {
    (void)owner;
    if (instance == NULL || instance == Py_None) {
        Py_INCREF(function);
        return function;
    }
    return PyMethod_New(function, instance);
}

static PyObject *vm2_make_function(PyObject *program, PyObject *globals) {
    VM2Function *function = (VM2Function *)VM2FunctionType.tp_alloc(&VM2FunctionType, 0);
    if (function == NULL) return NULL;
    Py_INCREF(program);
    Py_INCREF(globals);
    function->program = program;
    function->globals = globals;
    return (PyObject *)function;
}

static int vm2_function_traverse(VM2Function *self, visitproc visit, void *arg) {
    Py_VISIT(self->program);
    Py_VISIT(self->globals);
    return 0;
}

static int vm2_function_clear(VM2Function *self) {
    Py_CLEAR(self->program);
    Py_CLEAR(self->globals);
    return 0;
}

static void vm2_function_dealloc(VM2Function *self) {
    PyObject_GC_UnTrack(self);
    vm2_function_clear(self);
    Py_TYPE(self)->tp_free((PyObject *)self);
}

static PyObject *vm2_function_call(PyObject *callable, PyObject *args, PyObject *kwargs) {
    VM2Function *function = (VM2Function *)callable;
    PyObject *parameters = PyDict_GetItemString(function->program, "params");
    if (parameters == NULL || !PyList_Check(parameters)) {
        PyErr_SetString(PyExc_RuntimeError, "Invalid SVM2 function parameter table");
        return NULL;
    }
    Py_ssize_t parameter_count = PyList_GET_SIZE(parameters);
    Py_ssize_t positional_count = PyTuple_GET_SIZE(args);
    if (positional_count > parameter_count) {
        PyErr_SetString(PyExc_TypeError, "Too many positional arguments for SVM2 function");
        return NULL;
    }
    if (kwargs != NULL && !PyDict_Check(kwargs)) {
        PyErr_SetString(PyExc_TypeError, "Invalid keyword arguments for SVM2 function");
        return NULL;
    }

    PyObject *locals = PyDict_New();
    if (locals == NULL) return NULL;

    for (Py_ssize_t index = 0; index < parameter_count; ++index) {
        PyObject *parameter = PyList_GET_ITEM(parameters, index);
        const char *name = as_utf8(parameter, "parameter name");
        if (name == NULL) {
            Py_DECREF(locals);
            return NULL;
        }
        PyObject *value = NULL;
        int from_position = index < positional_count;
        int from_keyword = kwargs != NULL && PyDict_GetItemWithError(kwargs, parameter) != NULL;
        if (PyErr_Occurred()) {
            Py_DECREF(locals);
            return NULL;
        }
        if (from_position && from_keyword) {
            Py_DECREF(locals);
            PyErr_Format(PyExc_TypeError, "Multiple values for argument '%s'", name);
            return NULL;
        }
        if (from_position) {
            value = PyTuple_GET_ITEM(args, index);
        } else if (from_keyword) {
            value = PyDict_GetItemWithError(kwargs, parameter);
            if (value == NULL) {
                Py_DECREF(locals);
                return NULL;
            }
        } else {
            Py_DECREF(locals);
            PyErr_Format(PyExc_TypeError, "Missing required argument '%s'", name);
            return NULL;
        }
        if (PyDict_SetItem(locals, parameter, value) < 0) {
            Py_DECREF(locals);
            return NULL;
        }
    }

    if (kwargs != NULL) {
        Py_ssize_t position = 0;
        PyObject *key, *value;
        while (PyDict_Next(kwargs, &position, &key, &value)) {
            int found = 0;
            for (Py_ssize_t index = 0; index < parameter_count; ++index) {
                if (PyObject_RichCompareBool(key, PyList_GET_ITEM(parameters, index), Py_EQ) == 1) {
                    found = 1;
                    break;
                }
                if (PyErr_Occurred()) {
                    Py_DECREF(locals);
                    return NULL;
                }
            }
            if (!found) {
                Py_DECREF(locals);
                PyErr_SetString(PyExc_TypeError, "Unexpected keyword argument for SVM2 function");
                return NULL;
            }
        }
    }

    PyObject *result = NULL;
    if (vm2_run_program(function->program, function->globals, locals, &result) < 0) {
        Py_DECREF(locals);
        return NULL;
    }
    Py_DECREF(locals);
    if (result == NULL) Py_RETURN_NONE;
    return result;
}

static int vm2_run_program(PyObject *program, PyObject *globals, PyObject *locals, PyObject **return_value) {
    PyObject *code = PyDict_GetItemString(program, "code");
    PyObject *local_names = PyDict_GetItemString(program, "locals");
    PyObject *scope = PyDict_GetItemString(program, "scope");
    int class_scope = scope != NULL && PyUnicode_Check(scope) &&
        PyUnicode_CompareWithASCIIString(scope, "class") == 0;
    if (code == NULL || !PyList_Check(code) ||
        local_names == NULL || !PyList_Check(local_names) ||
        scope == NULL || !PyUnicode_Check(scope)) {
        PyErr_SetString(PyExc_ValueError, "Invalid SVM2 instruction stream or local-name table");
        return -1;
    }
    PyObject *opcode_key_object = PyDict_GetItemString(program, "opcode_key");
    if (opcode_key_object == NULL) {
        PyErr_SetString(PyExc_ValueError, "SVM2 program is missing its opcode key");
        return -1;
    }
    long opcode_key = PyLong_AsLong(opcode_key_object);
    if (opcode_key == -1 && PyErr_Occurred()) return -1;
    if (opcode_key < 1 || opcode_key > 255) {
        PyErr_SetString(PyExc_ValueError, "Invalid SVM2 opcode key");
        return -1;
    }

    Py_ssize_t code_size = PyList_GET_SIZE(code);
    if (code_size > SOBF2_MAX_INSTRUCTIONS) {
        PyErr_SetString(PyExc_ValueError, "SVM2 instruction limit exceeded");
        return -1;
    }
    intptr_t previous_depth = (intptr_t)PyThread_tss_get(&VM2RecursionDepth);
    if (previous_depth >= (intptr_t)Py_GetRecursionLimit()) {
        PyErr_SetString(PyExc_RecursionError,
                        "maximum recursion depth exceeded while executing SVM2 bytecode");
        return -1;
    }
    if (PyThread_tss_set(&VM2RecursionDepth, (void *)(previous_depth + 1)) != 0) {
        PyErr_SetString(PyExc_RuntimeError, "Unable to update SVM2 recursion state");
        return -1;
    }
    if (Py_EnterRecursiveCall(" while executing SVM2 bytecode") != 0) {
        PyThread_tss_set(&VM2RecursionDepth, (void *)previous_depth);
        return -1;
    }
    PyObject *stack = PyList_New(0);
    if (stack == NULL) {
        Py_LeaveRecursiveCall();
        PyThread_tss_set(&VM2RecursionDepth, (void *)previous_depth);
        return -1;
    }
    Py_ssize_t pc = 0;
    PyObject *final_result = NULL;
    VM2ExceptionHandler *exception_handlers = NULL;
    Py_ssize_t exception_handler_count = 0;
    PyObject *active_exception_type = NULL;
    PyObject *active_exception = NULL;
    PyObject *active_traceback = NULL;

run_loop:
    while (pc < code_size) {
        PyObject *instruction = PyList_GET_ITEM(code, pc++);
        if (!PyList_Check(instruction) || PyList_GET_SIZE(instruction) != 2) {
            PyErr_SetString(PyExc_ValueError, "Malformed SVM2 instruction");
            goto error;
        }
        long opcode = PyLong_AsLong(PyList_GET_ITEM(instruction, 0));
        if (opcode == -1 && PyErr_Occurred()) goto error;
        if (opcode < 0 || opcode > 255) {
            PyErr_SetString(PyExc_ValueError, "Invalid encoded SVM2 opcode");
            goto error;
        }
        opcode ^= opcode_key;
        PyObject *argument = PyList_GET_ITEM(instruction, 1);

        if (opcode == 0) {
            if (stack_push(stack, decode_constant(argument)) < 0) goto error;
        } else if (opcode == 1) {
            if (stack_push(stack, load_name(locals, globals, argument, local_names, class_scope)) < 0) goto error;
        } else if (opcode == 2) {
            PyObject *value = stack_pop(stack);
            const char *name = as_utf8(argument, "store name");
            if (value == NULL || name == NULL) {
                Py_XDECREF(value);
                goto error;
            }
            int status = PyDict_SetItemString(locals, name, value);
            Py_DECREF(value);
            if (status < 0) goto error;
        } else if (opcode == 3) {
            PyObject *value = stack_pop(stack);
            if (value == NULL) goto error;
            Py_DECREF(value);
        } else if (opcode == 4) {
            Py_ssize_t size = PyList_GET_SIZE(stack);
            if (size <= 0) {
                PyErr_SetString(PyExc_RuntimeError, "SVM2 stack underflow");
                goto error;
            }
            if (stack_push_ref(stack, PyList_GET_ITEM(stack, size - 1)) < 0) goto error;
        } else if (opcode == 5 || opcode == 6 || opcode == 7) {
            const char *operation = as_utf8(argument, "operator");
            if (operation == NULL) goto error;
            PyObject *right = stack_pop(stack);
            if (right == NULL) goto error;
            PyObject *result = NULL;
            if (opcode == 6) {
                result = unary_operation(operation, right);
                Py_DECREF(right);
            } else {
                PyObject *left = stack_pop(stack);
                if (left == NULL) {
                    Py_DECREF(right);
                    goto error;
                }
                result = opcode == 5
                    ? binary_operation(operation, left, right)
                    : compare_operation(operation, left, right);
                Py_DECREF(left);
                Py_DECREF(right);
            }
            if (stack_push(stack, result) < 0) goto error;
        } else if (opcode == 8) {
            const char *attribute = as_utf8(argument, "attribute");
            PyObject *object = stack_pop(stack);
            if (object == NULL || attribute == NULL) {
                Py_XDECREF(object);
                goto error;
            }
            PyObject *value = PyObject_GetAttrString(object, attribute);
            Py_DECREF(object);
            if (stack_push(stack, value) < 0) goto error;
        } else if (opcode == 9) {
            PyObject *key = stack_pop(stack);
            PyObject *object = stack_pop(stack);
            if (key == NULL || object == NULL) {
                Py_XDECREF(key); Py_XDECREF(object);
                goto error;
            }
            PyObject *value = PyObject_GetItem(object, key);
            Py_DECREF(key); Py_DECREF(object);
            if (stack_push(stack, value) < 0) goto error;
        } else if (opcode == 10 || opcode == 11) {
            long count = PyLong_AsLong(argument);
            if ((count == -1 && PyErr_Occurred()) || count < 0 || count > code_size) {
                PyErr_SetString(PyExc_ValueError, "Invalid SVM2 collection size");
                goto error;
            }
            PyObject *collection = opcode == 10 ? PyList_New(count) : PyTuple_New(count);
            if (collection == NULL) goto error;
            for (long index = count - 1; index >= 0; --index) {
                PyObject *value = stack_pop(stack);
                if (value == NULL) {
                    Py_DECREF(collection);
                    goto error;
                }
                if (opcode == 10) PyList_SET_ITEM(collection, index, value);
                else PyTuple_SET_ITEM(collection, index, value);
            }
            if (stack_push(stack, collection) < 0) goto error;
        } else if (opcode == 12) {
            long count = PyLong_AsLong(argument);
            if ((count == -1 && PyErr_Occurred()) || count < 0 || count > code_size) {
                PyErr_SetString(PyExc_ValueError, "Invalid SVM2 dictionary size");
                goto error;
            }
            PyObject *dictionary = PyDict_New();
            PyObject *entries = PyList_New((Py_ssize_t)count * 2);
            if (dictionary == NULL || entries == NULL) {
                Py_XDECREF(dictionary); Py_XDECREF(entries);
                goto error;
            }
            for (long index = count - 1; index >= 0; --index) {
                PyObject *value = stack_pop(stack);
                PyObject *key = stack_pop(stack);
                if (value == NULL || key == NULL) {
                    Py_XDECREF(value); Py_XDECREF(key);
                    Py_DECREF(entries); Py_DECREF(dictionary);
                    goto error;
                }
                PyList_SET_ITEM(entries, (Py_ssize_t)index * 2, key);
                PyList_SET_ITEM(entries, (Py_ssize_t)index * 2 + 1, value);
            }
            for (long index = 0; index < count; ++index) {
                PyObject *key = PyList_GET_ITEM(entries, (Py_ssize_t)index * 2);
                PyObject *value = PyList_GET_ITEM(entries, (Py_ssize_t)index * 2 + 1);
                if (PyDict_SetItem(dictionary, key, value) < 0) {
                    Py_DECREF(entries); Py_DECREF(dictionary);
                    goto error;
                }
            }
            Py_DECREF(entries);
            if (stack_push(stack, dictionary) < 0) goto error;
        } else if (opcode == 13) {
            if (!PyList_Check(argument) || PyList_GET_SIZE(argument) != 2) {
                PyErr_SetString(PyExc_ValueError, "Malformed SVM2 call instruction");
                goto error;
            }
            long positional_count = PyLong_AsLong(PyList_GET_ITEM(argument, 0));
            PyObject *keyword_names = PyList_GET_ITEM(argument, 1);
            if ((positional_count == -1 && PyErr_Occurred()) ||
                positional_count < 0 || !PyList_Check(keyword_names)) {
                PyErr_SetString(PyExc_ValueError, "Invalid SVM2 call arguments");
                goto error;
            }
            Py_ssize_t keyword_count = PyList_GET_SIZE(keyword_names);
            PyObject *keyword_values = PyDict_New();
            PyObject *keyword_value_list = PyList_New(keyword_count);
            PyObject *call_args = PyTuple_New(positional_count);
            if (keyword_values == NULL || keyword_value_list == NULL || call_args == NULL) {
                Py_XDECREF(keyword_values); Py_XDECREF(keyword_value_list); Py_XDECREF(call_args);
                goto error;
            }
            for (Py_ssize_t index = keyword_count - 1; index >= 0; --index) {
                PyObject *value = stack_pop(stack);
                if (value == NULL) {
                    Py_DECREF(keyword_values); Py_DECREF(keyword_value_list); Py_DECREF(call_args);
                    goto error;
                }
                PyList_SET_ITEM(keyword_value_list, index, value);
            }
            for (Py_ssize_t index = 0; index < keyword_count; ++index) {
                PyObject *name = PyList_GET_ITEM(keyword_names, index);
                PyObject *value = PyList_GET_ITEM(keyword_value_list, index);
                if (PyDict_SetItem(keyword_values, name, value) < 0) {
                    Py_DECREF(keyword_values); Py_DECREF(keyword_value_list); Py_DECREF(call_args);
                    goto error;
                }
            }
            Py_DECREF(keyword_value_list);
            for (long index = positional_count - 1; index >= 0; --index) {
                PyObject *value = stack_pop(stack);
                if (value == NULL) {
                    Py_DECREF(keyword_values); Py_DECREF(call_args);
                    goto error;
                }
                PyTuple_SET_ITEM(call_args, index, value);
            }
            PyObject *callable = stack_pop(stack);
            if (callable == NULL) {
                Py_DECREF(keyword_values); Py_DECREF(call_args);
                goto error;
            }
            PyObject *result = PyObject_Call(callable, call_args,
                keyword_count ? keyword_values : NULL);
            Py_DECREF(callable); Py_DECREF(keyword_values); Py_DECREF(call_args);
            if (stack_push(stack, result) < 0) goto error;
        } else if (opcode == 14) {
            long target = PyLong_AsLong(argument);
            if ((target == -1 && PyErr_Occurred()) || target < 0 || target > code_size) {
                PyErr_SetString(PyExc_ValueError, "Invalid SVM2 jump target");
                goto error;
            }
            pc = (Py_ssize_t)target;
        } else if (opcode == 15 || opcode == 16) {
            long target = PyLong_AsLong(argument);
            if ((target == -1 && PyErr_Occurred()) || target < 0 || target > code_size) {
                PyErr_SetString(PyExc_ValueError, "Invalid SVM2 conditional jump target");
                goto error;
            }
            PyObject *condition = stack_pop(stack);
            if (condition == NULL) goto error;
            int truth = PyObject_IsTrue(condition);
            Py_DECREF(condition);
            if (truth < 0) goto error;
            if ((opcode == 15 && !truth) || (opcode == 16 && truth)) pc = (Py_ssize_t)target;
        } else if (opcode == 17) {
            PyObject *object = stack_pop(stack);
            if (object == NULL) goto error;
            PyObject *iterator = PyObject_GetIter(object);
            Py_DECREF(object);
            if (stack_push(stack, iterator) < 0) goto error;
        } else if (opcode == 18) {
            long target = PyLong_AsLong(argument);
            Py_ssize_t size = PyList_GET_SIZE(stack);
            if ((target == -1 && PyErr_Occurred()) || target < 0 || target > code_size || size <= 0) {
                PyErr_SetString(PyExc_ValueError, "Invalid SVM2 iterator instruction");
                goto error;
            }
            PyObject *iterator = PyList_GET_ITEM(stack, size - 1);
            PyObject *value = PyIter_Next(iterator);
            if (value == NULL) {
                if (PyErr_Occurred()) goto error;
                PyObject *discarded = stack_pop(stack);
                Py_XDECREF(discarded);
                if (PyErr_Occurred()) goto error;
                pc = (Py_ssize_t)target;
            } else if (stack_push(stack, value) < 0) {
                goto error;
            }
        } else if (opcode == 19) {
            if (!PyList_Check(argument) || PyList_GET_SIZE(argument) != 3) {
                PyErr_SetString(PyExc_ValueError, "Malformed SVM2 import instruction");
                goto error;
            }
            PyObject *module_name = PyList_GET_ITEM(argument, 0);
            PyObject *binding_name = PyList_GET_ITEM(argument, 1);
            PyObject *top_level = PyList_GET_ITEM(argument, 2);
            const char *module_text = as_utf8(module_name, "module name");
            const char *binding_text = as_utf8(binding_name, "import binding");
            int bind_top = PyObject_IsTrue(top_level);
            if (module_text == NULL || binding_text == NULL || bind_top < 0) goto error;
            PyObject *module = PyImport_ImportModule(module_text);
            if (module == NULL) goto error;
            if (bind_top) {
                const char *dot = strchr(module_text, '.');
                if (dot != NULL) {
                    Py_DECREF(module);
                    Py_ssize_t length = (Py_ssize_t)(dot - module_text);
                    PyObject *top_name = PyUnicode_FromStringAndSize(module_text, length);
                    if (top_name == NULL) goto error;
                    const char *top_text = PyUnicode_AsUTF8(top_name);
                    module = top_text ? PyImport_ImportModule(top_text) : NULL;
                    Py_DECREF(top_name);
                    if (module == NULL) goto error;
                }
            }
            int status = PyDict_SetItemString(locals, binding_text, module);
            Py_DECREF(module);
            if (status < 0) goto error;
        } else if (opcode == 20) {
            if (!PyList_Check(argument) || PyList_GET_SIZE(argument) != 3) {
                PyErr_SetString(PyExc_ValueError, "Malformed SVM2 from-import instruction");
                goto error;
            }
            const char *module_name = as_utf8(PyList_GET_ITEM(argument, 0), "module name");
            const char *attribute = as_utf8(PyList_GET_ITEM(argument, 1), "import attribute");
            const char *binding = as_utf8(PyList_GET_ITEM(argument, 2), "import binding");
            if (module_name == NULL || attribute == NULL || binding == NULL) goto error;
            PyObject *module = PyImport_ImportModule(module_name);
            if (module == NULL) goto error;
            PyObject *value = PyObject_GetAttrString(module, attribute);
            Py_DECREF(module);
            if (value == NULL && PyErr_ExceptionMatches(PyExc_AttributeError)) {
                PyErr_Clear();
                size_t length = strlen(module_name) + strlen(attribute) + 2;
                char *qualified = PyMem_Malloc(length);
                if (qualified == NULL) goto error;
                PyOS_snprintf(qualified, length, "%s.%s", module_name, attribute);
                value = PyImport_ImportModule(qualified);
                PyMem_Free(qualified);
            }
            if (value == NULL) goto error;
            int status = PyDict_SetItemString(locals, binding, value);
            Py_DECREF(value);
            if (status < 0) goto error;
        } else if (opcode == 21) {
            if (!PyDict_Check(argument)) {
                PyErr_SetString(PyExc_ValueError, "Invalid nested SVM2 function program");
                goto error;
            }
            if (stack_push(stack, vm2_make_function(argument, globals)) < 0) goto error;
        } else if (opcode == 22) {
            final_result = stack_pop(stack);
            if (final_result == NULL && PyErr_Occurred()) goto error;
            break;
        } else if (opcode == 23) {
            long count = PyLong_AsLong(argument);
            if ((count == -1 && PyErr_Occurred()) || count < 0 || count > code_size) {
                PyErr_SetString(PyExc_ValueError, "Invalid SVM2 unpack size");
                goto error;
            }
            PyObject *sequence = stack_pop(stack);
            if (sequence == NULL) goto error;
            PyObject *fast = PySequence_Fast(sequence, "SVM2 unpacking requires an iterable");
            Py_DECREF(sequence);
            if (fast == NULL) goto error;
            if (PySequence_Fast_GET_SIZE(fast) != count) {
                Py_DECREF(fast);
                PyErr_SetString(PyExc_ValueError, "SVM2 unpacking item count does not match");
                goto error;
            }
            for (long index = count - 1; index >= 0; --index) {
                PyObject *value = PySequence_Fast_GET_ITEM(fast, index);
                if (stack_push_ref(stack, value) < 0) {
                    Py_DECREF(fast);
                    goto error;
                }
            }
            Py_DECREF(fast);
        } else if (opcode == 24) {
            if (!PyList_Check(argument) || PyList_GET_SIZE(argument) != 2) {
                PyErr_SetString(PyExc_ValueError, "Malformed SVM2 format instruction");
                goto error;
            }
            long conversion = PyLong_AsLong(PyList_GET_ITEM(argument, 0));
            int has_spec = PyObject_IsTrue(PyList_GET_ITEM(argument, 1));
            if ((conversion == -1 && PyErr_Occurred()) || has_spec < 0) goto error;
            PyObject *format_spec = has_spec ? stack_pop(stack) : NULL;
            PyObject *value = stack_pop(stack);
            if (value == NULL || (has_spec && format_spec == NULL)) {
                Py_XDECREF(value); Py_XDECREF(format_spec);
                goto error;
            }
            PyObject *converted = value;
            if (conversion == 115) {
                converted = PyObject_Str(value);
            } else if (conversion == 114) {
                converted = PyObject_Repr(value);
            } else if (conversion == 97) {
                converted = PyObject_ASCII(value);
            } else if (conversion != -1) {
                Py_DECREF(value);
                Py_XDECREF(format_spec);
                PyErr_SetString(PyExc_ValueError, "Unsupported SVM2 f-string conversion");
                goto error;
            } else {
                Py_INCREF(converted);
            }
            Py_DECREF(value);
            if (converted == NULL) {
                Py_XDECREF(format_spec);
                goto error;
            }
            if (!has_spec) {
                format_spec = PyUnicode_FromString("");
                if (format_spec == NULL) {
                    Py_DECREF(converted);
                    goto error;
                }
            }
            PyObject *formatted = PyObject_Format(converted, format_spec);
            Py_DECREF(converted);
            Py_DECREF(format_spec);
            if (stack_push(stack, formatted) < 0) goto error;
        } else if (opcode == 25) {
            long count = PyLong_AsLong(argument);
            if ((count == -1 && PyErr_Occurred()) || count < 0 || count > code_size) {
                PyErr_SetString(PyExc_ValueError, "Invalid SVM2 string build size");
                goto error;
            }
            PyObject *parts = PyTuple_New(count);
            if (parts == NULL) goto error;
            for (long index = count - 1; index >= 0; --index) {
                PyObject *value = stack_pop(stack);
                if (value == NULL) {
                    Py_DECREF(parts);
                    goto error;
                }
                PyTuple_SET_ITEM(parts, index, value);
            }
            PyObject *separator = PyUnicode_FromString("");
            PyObject *result = separator ? PyUnicode_Join(separator, parts) : NULL;
            Py_XDECREF(separator);
            Py_DECREF(parts);
            if (stack_push(stack, result) < 0) goto error;
        } else if (opcode == 26) {
            const char *name = as_utf8(argument, "delete name");
            if (name == NULL) goto error;
            if (PyDict_DelItemString(locals, name) < 0) {
                if (!PyErr_ExceptionMatches(PyExc_KeyError)) goto error;
                PyErr_Clear();
                int is_local = PySequence_Contains(local_names, argument);
                if (is_local < 0) goto error;
                if (is_local) {
                    PyErr_Format(
                        PyExc_UnboundLocalError,
                        "cannot access local variable '%U' where it is not associated with a value",
                        argument
                    );
                } else {
                    PyErr_Format(PyExc_NameError, "name '%U' is not defined", argument);
                }
                goto error;
            }
        } else if (opcode == 27) {
            long count = PyLong_AsLong(argument);
            if ((count == -1 && PyErr_Occurred()) || (count != 2 && count != 3)) {
                PyErr_SetString(PyExc_ValueError, "Invalid SVM2 slice size");
                goto error;
            }
            PyObject *step = count == 3 ? stack_pop(stack) : Py_None;
            if (count != 3) Py_INCREF(step);
            PyObject *upper = stack_pop(stack);
            PyObject *lower = stack_pop(stack);
            if (step == NULL || upper == NULL || lower == NULL) {
                Py_XDECREF(step); Py_XDECREF(upper); Py_XDECREF(lower);
                goto error;
            }
            PyObject *slice = PySlice_New(lower, upper, step);
            Py_DECREF(step); Py_DECREF(upper); Py_DECREF(lower);
            if (stack_push(stack, slice) < 0) goto error;
        } else if (opcode == 28) {
            long count = PyLong_AsLong(argument);
            if ((count == -1 && PyErr_Occurred()) || count < 0 || count > code_size) {
                PyErr_SetString(PyExc_ValueError, "Invalid SVM2 set size");
                goto error;
            }
            PyObject *set = PySet_New(NULL);
            PyObject *values = PyList_New(count);
            if (set == NULL || values == NULL) {
                Py_XDECREF(set); Py_XDECREF(values);
                goto error;
            }
            for (long index = count - 1; index >= 0; --index) {
                PyObject *value = stack_pop(stack);
                if (value == NULL) {
                    Py_DECREF(set); Py_DECREF(values);
                    goto error;
                }
                PyList_SET_ITEM(values, index, value);
            }
            for (long index = 0; index < count; ++index) {
                if (PySet_Add(set, PyList_GET_ITEM(values, index)) < 0) {
                    Py_DECREF(set); Py_DECREF(values);
                    goto error;
                }
            }
            Py_DECREF(values);
            if (stack_push(stack, set) < 0) goto error;
        } else if (opcode == 29) {
            const char *attribute = as_utf8(argument, "stored attribute");
            PyObject *object = stack_pop(stack);
            PyObject *value = stack_pop(stack);
            if (attribute == NULL || object == NULL || value == NULL) {
                Py_XDECREF(object); Py_XDECREF(value);
                goto error;
            }
            int status = PyObject_SetAttrString(object, attribute, value);
            Py_DECREF(object); Py_DECREF(value);
            if (status < 0) goto error;
        } else if (opcode == 30) {
            PyObject *key = stack_pop(stack);
            PyObject *object = stack_pop(stack);
            PyObject *value = stack_pop(stack);
            if (key == NULL || object == NULL || value == NULL) {
                Py_XDECREF(key); Py_XDECREF(object); Py_XDECREF(value);
                goto error;
            }
            int status = PyObject_SetItem(object, key, value);
            Py_DECREF(key); Py_DECREF(object); Py_DECREF(value);
            if (status < 0) goto error;
        } else if (opcode == 31) {
            long target = PyLong_AsLong(argument);
            if ((target == -1 && PyErr_Occurred()) || target < 0 || target > code_size) {
                PyErr_SetString(PyExc_ValueError, "Invalid SVM2 exception target");
                goto error;
            }
            if (exception_handler_count >= SOBF2_MAX_EXCEPTION_DEPTH) {
                PyErr_SetString(PyExc_RecursionError, "SVM2 exception nesting limit exceeded");
                goto error;
            }
            if (exception_handlers == NULL) {
                exception_handlers = PyMem_Calloc(
                    SOBF2_MAX_EXCEPTION_DEPTH, sizeof(VM2ExceptionHandler)
                );
                if (exception_handlers == NULL) {
                    PyErr_NoMemory();
                    goto error;
                }
            }
            exception_handlers[exception_handler_count].target = (Py_ssize_t)target;
            exception_handlers[exception_handler_count].stack_depth = PyList_GET_SIZE(stack);
            exception_handler_count++;
        } else if (opcode == 32) {
            if (exception_handler_count <= 0) {
                PyErr_SetString(PyExc_RuntimeError, "SVM2 exception handler stack underflow");
                goto error;
            }
            exception_handler_count--;
        } else if (opcode == 33) {
            if (active_exception_type == NULL) {
                PyErr_SetString(PyExc_RuntimeError, "SVM2 has no active exception to match");
                goto error;
            }
            PyObject *matcher = stack_pop(stack);
            if (matcher == NULL) goto error;
            int matches = PyErr_GivenExceptionMatches(active_exception_type, matcher);
            Py_DECREF(matcher);
            if (matches < 0) goto error;
            if (stack_push(stack, PyBool_FromLong(matches)) < 0) goto error;
        } else if (opcode == 34) {
            if (active_exception == NULL) {
                PyErr_SetString(PyExc_RuntimeError, "SVM2 has no active exception value");
                goto error;
            }
            if (stack_push_ref(stack, active_exception) < 0) goto error;
        } else if (opcode == 35) {
            Py_CLEAR(active_exception_type);
            Py_CLEAR(active_exception);
            Py_CLEAR(active_traceback);
        } else if (opcode == 36) {
            if (active_exception_type == NULL || active_exception == NULL) {
                PyErr_SetString(PyExc_RuntimeError, "SVM2 cannot re-raise without an active exception");
                goto error;
            }
            Py_INCREF(active_exception_type);
            Py_INCREF(active_exception);
            Py_XINCREF(active_traceback);
            PyErr_Restore(active_exception_type, active_exception, active_traceback);
            active_exception_type = NULL;
            active_exception = NULL;
            active_traceback = NULL;
            goto error;
        } else if (opcode == 38) {
            PyObject *exception = stack_pop(stack);
            if (exception == NULL) goto error;
            if (PyExceptionClass_Check(exception)) {
                PyErr_SetNone(exception);
            } else if (PyExceptionInstance_Check(exception)) {
                PyErr_SetObject((PyObject *)Py_TYPE(exception), exception);
            } else {
                PyErr_SetString(PyExc_TypeError, "exceptions must derive from BaseException");
            }
            Py_DECREF(exception);
            goto error;
        } else if (opcode == 37) {
            if (!PyList_Check(argument) || PyList_GET_SIZE(argument) != 3) {
                PyErr_SetString(PyExc_ValueError, "Malformed SVM2 class instruction");
                goto error;
            }
            const char *class_name_text = as_utf8(PyList_GET_ITEM(argument, 0), "class name");
            long base_count = PyLong_AsLong(PyList_GET_ITEM(argument, 1));
            PyObject *class_program = PyList_GET_ITEM(argument, 2);
            if (class_name_text == NULL || (base_count == -1 && PyErr_Occurred()) ||
                base_count < 0 || base_count > code_size || !PyDict_Check(class_program)) {
                if (!PyErr_Occurred()) PyErr_SetString(PyExc_ValueError, "Invalid SVM2 class metadata");
                goto error;
            }
            PyObject *class_name = PyUnicode_FromString(class_name_text);
            PyObject *bases = PyTuple_New(base_count);
            PyObject *namespace = PyDict_New();
            if (class_name == NULL || bases == NULL || namespace == NULL) {
                Py_XDECREF(class_name); Py_XDECREF(bases); Py_XDECREF(namespace);
                goto error;
            }
            for (long index = base_count - 1; index >= 0; --index) {
                PyObject *base = stack_pop(stack);
                if (base == NULL) {
                    Py_DECREF(class_name); Py_DECREF(bases); Py_DECREF(namespace);
                    goto error;
                }
                PyTuple_SET_ITEM(bases, index, base);
            }
            PyObject *module_name = PyDict_GetItemString(globals, "__name__");
            if (module_name == NULL) module_name = PyUnicode_FromString("__main__");
            else Py_INCREF(module_name);
            if (module_name == NULL ||
                PyDict_SetItemString(namespace, "__module__", module_name) < 0 ||
                PyDict_SetItemString(namespace, "__qualname__", class_name) < 0) {
                Py_XDECREF(module_name); Py_DECREF(class_name); Py_DECREF(bases); Py_DECREF(namespace);
                goto error;
            }
            Py_DECREF(module_name);
            PyObject *class_result = NULL;
            if (vm2_run_program(class_program, globals, namespace, &class_result) < 0) {
                Py_XDECREF(class_result); Py_DECREF(class_name); Py_DECREF(bases); Py_DECREF(namespace);
                goto error;
            }
            Py_XDECREF(class_result);
            PyObject *created_class = PyObject_CallFunctionObjArgs(
                (PyObject *)&PyType_Type, class_name, bases, namespace, NULL
            );
            Py_DECREF(class_name); Py_DECREF(bases); Py_DECREF(namespace);
            if (stack_push(stack, created_class) < 0) goto error;
        } else {
            PyErr_Format(PyExc_ValueError, "Unknown SVM2 opcode: %ld", opcode);
            goto error;
        }
    }

    Py_DECREF(stack);
    Py_CLEAR(active_exception_type);
    Py_CLEAR(active_exception);
    Py_CLEAR(active_traceback);
    PyMem_Free(exception_handlers);
    if (return_value != NULL) {
        if (final_result == NULL) {
            Py_INCREF(Py_None);
            final_result = Py_None;
        }
        *return_value = final_result;
    } else {
        Py_XDECREF(final_result);
    }
    Py_LeaveRecursiveCall();
    PyThread_tss_set(&VM2RecursionDepth, (void *)previous_depth);
    return 0;

error:
    if (exception_handler_count > 0 && PyErr_Occurred()) {
        VM2ExceptionHandler handler = exception_handlers[--exception_handler_count];
        PyObject *exception_type = NULL;
        PyObject *exception_value = NULL;
        PyObject *exception_traceback = NULL;
        PyErr_Fetch(&exception_type, &exception_value, &exception_traceback);
        PyErr_NormalizeException(&exception_type, &exception_value, &exception_traceback);
        if (PyErr_Occurred() || exception_type == NULL || exception_value == NULL ||
            handler.stack_depth < 0 || handler.stack_depth > PyList_GET_SIZE(stack)) {
            Py_XDECREF(exception_type);
            Py_XDECREF(exception_value);
            Py_XDECREF(exception_traceback);
            goto cleanup_error;
        }
        if (PyList_SetSlice(stack, handler.stack_depth, PyList_GET_SIZE(stack), NULL) < 0) {
            Py_XDECREF(exception_type);
            Py_XDECREF(exception_value);
            Py_XDECREF(exception_traceback);
            goto cleanup_error;
        }
        Py_CLEAR(active_exception_type);
        Py_CLEAR(active_exception);
        Py_CLEAR(active_traceback);
        active_exception_type = exception_type;
        active_exception = exception_value;
        active_traceback = exception_traceback;
        pc = handler.target;
        goto run_loop;
    }

cleanup_error:
    Py_DECREF(stack);
    Py_XDECREF(final_result);
    Py_CLEAR(active_exception_type);
    Py_CLEAR(active_exception);
    Py_CLEAR(active_traceback);
    PyMem_Free(exception_handlers);
    Py_LeaveRecursiveCall();
    PyThread_tss_set(&VM2RecursionDepth, (void *)previous_depth);
    return -1;
}

static PyObject *vm2_run(PyObject *self, PyObject *args) {
    (void)self;
    PyObject *blob = NULL;
    PyObject *globals = NULL;
    if (!PyArg_ParseTuple(args, "OO:run", &blob, &globals)) return NULL;
    if (!PyBytes_Check(blob) || !PyDict_Check(globals)) {
        PyErr_SetString(PyExc_TypeError, "SVM2 run expects (bytes payload, dict globals)");
        return NULL;
    }
    Py_ssize_t blob_size = PyBytes_GET_SIZE(blob);
    const char *blob_data = PyBytes_AS_STRING(blob);
    if (blob_size <= SOBF2_MAGIC_SIZE || blob_size > SOBF2_MAX_BLOB + SOBF2_MAGIC_SIZE ||
        memcmp(blob_data, SOBF2_MAGIC, SOBF2_MAGIC_SIZE) != 0) {
        PyErr_SetString(PyExc_ValueError, "Invalid SVM2 payload header or size");
        return NULL;
    }

    PyObject *zlib = PyImport_ImportModule("zlib");
    if (zlib == NULL) return NULL;
    PyObject *factory = PyObject_GetAttrString(zlib, "decompressobj");
    Py_DECREF(zlib);
    if (factory == NULL) return NULL;
    PyObject *decompressor = PyObject_CallNoArgs(factory);
    Py_DECREF(factory);
    if (decompressor == NULL) return NULL;
    PyObject *packed = PyBytes_FromStringAndSize(
        blob_data + SOBF2_MAGIC_SIZE, blob_size - SOBF2_MAGIC_SIZE);
    if (packed == NULL) {
        Py_DECREF(decompressor);
        return NULL;
    }
    PyObject *plain = PyObject_CallMethod(
        decompressor, "decompress", "On", packed, (Py_ssize_t)(SOBF2_MAX_PLAIN + 1));
    Py_DECREF(packed);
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
    if (PyBytes_GET_SIZE(plain) > SOBF2_MAX_PLAIN || !eof || !tail_empty || !unused_empty) {
        Py_DECREF(plain);
        PyErr_SetString(PyExc_ValueError, "SVM2 compressed payload is invalid or too large");
        return NULL;
    }

    PyObject *json = PyImport_ImportModule("json");
    if (json == NULL) {
        Py_DECREF(plain);
        return NULL;
    }
    PyObject *loads = PyObject_GetAttrString(json, "loads");
    Py_DECREF(json);
    if (loads == NULL) {
        Py_DECREF(plain);
        return NULL;
    }
    PyObject *program = PyObject_CallFunctionObjArgs(loads, plain, NULL);
    Py_DECREF(loads);
    Py_DECREF(plain);
    if (program == NULL) return NULL;
    if (!PyDict_Check(program)) {
        Py_DECREF(program);
        PyErr_SetString(PyExc_ValueError, "SVM2 program root must be an object");
        return NULL;
    }
    PyObject *version = PyDict_GetItemString(program, "version");
    long version_number = version ? PyLong_AsLong(version) : -1;
    if (version_number != 4 || PyErr_Occurred()) {
        Py_DECREF(program);
        PyErr_Clear();
        PyErr_SetString(PyExc_ValueError, "Unsupported SVM2 program version");
        return NULL;
    }

    PyObject *result = NULL;
    int status = vm2_run_program(program, globals, globals, &result);
    Py_DECREF(program);
    if (status < 0) return NULL;
    Py_XDECREF(result);
    Py_RETURN_NONE;
}

static PyMethodDef VM2Methods[] = {
    {"run", vm2_run, METH_VARARGS, "Execute a versioned SVM2 instruction program."},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef VM2Module = {
    PyModuleDef_HEAD_INIT,
    "_satanobf_vm2",
    "SATANOBF SVM2 native instruction interpreter.",
    -1,
    VM2Methods
};

PyMODINIT_FUNC PyInit__satanobf_vm2(void) {
    if (!PyThread_tss_is_created(&VM2RecursionDepth) &&
        PyThread_tss_create(&VM2RecursionDepth) != 0) {
        PyErr_SetString(PyExc_RuntimeError, "Unable to initialize SVM2 recursion state");
        return NULL;
    }
    VM2FunctionType.tp_name = "_satanobf_vm2.VMFunction";
    VM2FunctionType.tp_basicsize = sizeof(VM2Function);
    VM2FunctionType.tp_flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_HAVE_GC;
    VM2FunctionType.tp_call = vm2_function_call;
    VM2FunctionType.tp_descr_get = vm2_function_descr_get;
    VM2FunctionType.tp_traverse = (traverseproc)vm2_function_traverse;
    VM2FunctionType.tp_clear = (inquiry)vm2_function_clear;
    VM2FunctionType.tp_dealloc = (destructor)vm2_function_dealloc;
    VM2FunctionType.tp_alloc = PyType_GenericAlloc;
    VM2FunctionType.tp_free = PyObject_GC_Del;
    if (PyType_Ready(&VM2FunctionType) < 0) return NULL;
    PyObject *module = PyModule_Create(&VM2Module);
    if (module == NULL) return NULL;
    if (PyModule_AddIntConstant(module, "SVM2_FORMAT_VERSION", 4) < 0) {
        Py_DECREF(module);
        return NULL;
    }
    return module;
}
