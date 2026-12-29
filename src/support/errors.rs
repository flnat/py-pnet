use pyo3::exceptions::{PyOverflowError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyTuple;

/// A packet cannot be decoded, or cannot be built from the given values.
#[pyclass(extends = PyValueError, module = "pnet.packet", subclass)]
pub struct PacketError;

#[pymethods]
impl PacketError {
    #[new]
    #[pyo3(signature = (*_args: "object"))]
    fn new(_args: &Bound<'_, PyTuple>) -> Self {
        Self
    }
}

pub fn packet_error(message: String) -> PyErr {
    PyErr::new::<PacketError, _>(message)
}

/// For an argument that accepts several types. PyO3's own message shows the names
/// of our Rust types.
pub fn wrong_type(expected: &str, object: Borrowed<'_, '_, PyAny>) -> PyErr {
    match object.get_type().name() {
        Ok(name) => PyTypeError::new_err(format!("expected {expected}, got {name}")),
        Err(error) => error,
    }
}

/// Puts `clearer` in place of an error about a wrong type, and keeps that one as
/// its cause. Any other error comes from the object itself, such as a
/// `MemoryError`, and stays.
pub fn explain(py: Python<'_>, error: PyErr, clearer: impl FnOnce() -> PyErr) -> PyErr {
    if !error.is_instance_of::<PyTypeError>(py) && !error.is_instance_of::<PyOverflowError>(py) {
        return error;
    }
    let clearer = clearer();
    clearer.set_cause(py, Some(error));
    clearer
}

/// Follows the name of what a pickle holds.
pub const NOT_LOADED: &str = "cannot be loaded, because the pickle is damaged or comes from \
                              another version of py-pnet";

/// Reads the state in a pickle. None if it has the wrong form, because PyO3's own
/// errors show the names of Rust types. Any other error stays.
pub fn read_state<'a, 'py, T>(state: Borrowed<'a, 'py, PyAny>) -> PyResult<Option<T>>
where
    T: FromPyObject<'a, 'py>,
{
    state.extract().map(Some).or_else(|error: T::Error| {
        let error = error.into();
        let py = state.py();
        let wrong_form = error.is_instance_of::<PyTypeError>(py)
            || error.is_instance_of::<PyValueError>(py)
            || error.is_instance_of::<PyOverflowError>(py);
        if wrong_form { Ok(None) } else { Err(error) }
    })
}
