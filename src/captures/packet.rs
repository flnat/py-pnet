use pyo3::inspect::PyStaticExpr;
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyBytes, PyType};
use pyo3::{intern, type_hint_identifier};

/// An object of the Python class `CapturedPacket`. PyO3 cannot extend `bytes` in one
/// build for all versions of Python.
pub struct CapturedPacket<'py>(Bound<'py, PyAny>);

impl<'py> CapturedPacket<'py> {
    pub fn new(
        py: Python<'py>,
        data: &[u8],
        time_ns: u64,
        link_type: u16,
        original_length: u32,
    ) -> PyResult<Self> {
        static CLASS: PyOnceLock<Py<PyType>> = PyOnceLock::new();
        static NEW: PyOnceLock<Py<PyAny>> = PyOnceLock::new();
        let class = CLASS.import(py, "pnet._captures", "CapturedPacket")?;
        let new = NEW.get_or_try_init(py, || {
            let new = py.get_type::<PyBytes>().getattr("__new__")?;
            PyResult::Ok(new.unbind())
        })?;
        // Unlike `PyBytes::new`, this reports missing memory as an error.
        let data = PyBytes::new_with(py, data.len(), |bytes| {
            bytes.copy_from_slice(data);
            Ok(())
        })?;
        // Skips `CapturedPacket.__new__`, which checks and converts its arguments.
        let packet = new.bind(py).call1((class, data))?;
        let info = (time_ns, link_type, original_length);
        packet.setattr(intern!(py, "_info"), info)?;
        Ok(Self(packet))
    }
}

impl<'py> IntoPyObject<'py> for CapturedPacket<'py> {
    type Target = PyAny;
    type Output = Bound<'py, PyAny>;
    type Error = PyErr;

    const OUTPUT_TYPE: PyStaticExpr = type_hint_identifier!("pnet._captures", "CapturedPacket");

    fn into_pyobject(self, _py: Python<'py>) -> PyResult<Self::Output> {
        Ok(self.0)
    }
}
