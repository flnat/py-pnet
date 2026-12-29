//! Python's files, so that everything that Python can open works.

use std::path::PathBuf;

use pyo3::exceptions::{PyRuntimeError, PyStopIteration, PyTypeError};
use pyo3::inspect::PyStaticExpr;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyString};
use pyo3::{PyTypeInfo, type_hint_identifier, type_hint_subscript, type_hint_union};

use crate::support::errors::wrong_type;

/// What a capture is read from, or written to if `WRITE`.
pub enum FileInput<const WRITE: bool> {
    Path(Py<PyAny>),
    Open(Py<PyAny>),
}

impl<'py, const WRITE: bool> FromPyObject<'_, 'py> for FileInput<WRITE> {
    type Error = PyErr;

    const INPUT_TYPE: PyStaticExpr = type_hint_union!(
        &<PathBuf as FromPyObject<'_, '_>>::INPUT_TYPE,
        &type_hint_subscript!(
            if WRITE {
                type_hint_identifier!("_typeshed", "SupportsWrite")
            } else {
                type_hint_identifier!("_typeshed", "SupportsRead")
            },
            PyBytes::TYPE_HINT
        )
    );

    fn extract(object: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        if object.is_instance_of::<PyString>() || object.hasattr("__fspath__")? {
            return Ok(Self::Path(object.to_owned().unbind()));
        }
        if object.hasattr(if WRITE { "write" } else { "read" })? {
            return Ok(Self::Open(object.to_owned().unbind()));
        }
        let expected = "a path or an open binary file";
        if !WRITE && object.is_instance_of::<PyBytes>() {
            return Err(PyTypeError::new_err(format!(
                "expected {expected}, got bytes. Put the contents of a file into io.BytesIO"
            )));
        }
        Err(wrong_type(expected, object))
    }
}

/// The same error, except for `StopIteration`. A loop would take it for its end, for
/// example one over the reader or over `map(writer.write, packets)`.
pub fn not_an_end(py: Python<'_>, error: PyErr) -> PyErr {
    if !error.is_instance_of::<PyStopIteration>(py) {
        return error;
    }
    let clearer = PyRuntimeError::new_err("the file raised StopIteration");
    clearer.set_cause(py, Some(error));
    clearer
}

/// The file handles text. `cause` is what it said itself.
pub fn text_mode(py: Python<'_>, mode: &str, cause: Option<PyErr>) -> PyErr {
    let error = PyTypeError::new_err(format!(
        "the file is open as text. Open it with the mode \"{mode}\""
    ));
    error.set_cause(py, cause);
    error
}
