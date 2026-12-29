use pyo3::IntoPyObjectExt;
use pyo3::inspect::PyStaticExpr;
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyBytes, PyType};
use pyo3::{intern, type_hint_identifier};

fn class(py: Python<'_>) -> PyResult<&Bound<'_, PyType>> {
    static CLASS: PyOnceLock<Py<PyType>> = PyOnceLock::new();
    CLASS.import(py, "pnet._captures", "CapturedPacket")
}

/// What a `CapturedPacket` knows besides its bytes.
pub struct Info {
    time_ns: Py<PyAny>,
    pub link_type: u16,
    pub original_length: u32,
}

impl Info {
    /// Any whole number, which may not fit into a file.
    pub fn time_ns<'py, T>(&self, py: Python<'py>) -> PyResult<Option<T>>
    where
        T: for<'a> FromPyObject<'a, 'py, Error = PyErr>,
    {
        self.time_ns.bind(py).extract()
    }
}

/// None if `object` is not a `CapturedPacket`.
pub fn info(object: &Bound<'_, PyAny>) -> PyResult<Option<Info>> {
    if !object.is_instance(class(object.py())?)? {
        return Ok(None);
    }
    let (time_ns, link_type, original_length) =
        object.getattr(intern!(object.py(), "_info"))?.extract()?;
    Ok(Some(Info {
        time_ns,
        link_type,
        original_length,
    }))
}

/// An object of the Python class `CapturedPacket`. PyO3 cannot extend `bytes` in one
/// build for all versions of Python.
pub struct CapturedPacket<'py>(Bound<'py, PyAny>);

impl<'py> CapturedPacket<'py> {
    pub fn new(
        py: Python<'py>,
        data: &[u8],
        time_ns: Option<i128>,
        link_type: u16,
        original_length: u32,
    ) -> PyResult<Self> {
        static NEW: PyOnceLock<Py<PyAny>> = PyOnceLock::new();
        let class = class(py)?;
        let new = NEW.get_or_try_init(py, || {
            let new = py.get_type::<PyBytes>().getattr("__new__")?;
            PyResult::Ok(new.unbind())
        })?;
        // Unlike `PyBytes::new`, this reports missing memory as an error.
        let data = PyBytes::new_with(py, data.len(), |bytes| {
            bytes.copy_from_slice(data);
            Ok(())
        })?;
        // Python takes longer for an integer of 128 bits, and nearly no time needs them.
        let time_ns = match time_ns.map(|time| i64::try_from(time).map_err(|_| time)) {
            None => py.None().into_bound(py),
            Some(Ok(time)) => time.into_bound_py_any(py)?,
            Some(Err(time)) => time.into_bound_py_any(py)?,
        };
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
