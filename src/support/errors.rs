use pyo3::exceptions::PyValueError;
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
