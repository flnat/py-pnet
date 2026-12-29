use pyo3::exceptions::{PyTypeError, PyValueError};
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
