use pyo3::buffer::PyBuffer;
use pyo3::exceptions::{PyBufferError, PyTypeError};
use pyo3::inspect::PyStaticExpr;
use pyo3::prelude::*;
use pyo3::types::PyTuple;

use crate::support::errors::packet_error;
use crate::support::guard::contain;

/// Decodes one field, turning a panic in pnet into `PacketError`.
pub fn read_field<T>(packet: &str, field: &str, read: impl FnOnce() -> T) -> PyResult<T> {
    contain(read).map_err(|_| packet_error(format!("{packet}.{field} is malformed")))
}

/// A copy of the bytes in any Python object that exposes them.
pub struct ByteInput(pub Box<[u8]>);

impl<'py> FromPyObject<'_, 'py> for ByteInput {
    type Error = PyErr;

    const INPUT_TYPE: PyStaticExpr = <PyBuffer<u8> as FromPyObject<'_, '_>>::INPUT_TYPE;

    fn extract(object: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        let py = object.py();
        let buffer = PyBuffer::<u8>::get(&object).map_err(|error| {
            // An array of wider items is the wrong type, not a broken buffer.
            if error.is_instance_of::<PyBufferError>(py) {
                PyTypeError::new_err("the items of the buffer must be bytes")
            } else {
                error
            }
        })?;
        Ok(Self(buffer.to_vec(py)?.into_boxed_slice()))
    }
}

/// Repeated items, such as TCP options, as a Python tuple.
pub struct Items<T>(pub Vec<T>);

impl<'py, T> IntoPyObject<'py> for Items<T>
where
    T: IntoPyObject<'py>,
{
    type Target = PyTuple;
    type Output = Bound<'py, PyTuple>;
    type Error = PyErr;

    const OUTPUT_TYPE: PyStaticExpr = pyo3::type_hint_subscript!(
        pyo3::type_hint_identifier!("builtins", "tuple"),
        T::OUTPUT_TYPE,
        PyStaticExpr::Constant {
            value: pyo3::inspect::PyStaticConstant::Ellipsis
        }
    );

    fn into_pyobject(self, py: Python<'py>) -> PyResult<Self::Output> {
        PyTuple::new(py, self.0)
    }
}

/// Declares a packet class on top of a pnet packet view.
///
/// Each field names its Python type and how to read it from the view. The
/// class owns a copy of its bytes and decodes a field when it is read.
macro_rules! packet {
    (
        $(#[$class_meta:meta])*
        $name:ident($view:ident) {
            $(
                $(#[$field_meta:meta])*
                $field:ident: $type:ty = $read:expr;
            )+
        }
    ) => {
        $(#[$class_meta])*
        #[allow(clippy::upper_case_acronyms)]
        #[pyo3::pyclass(frozen, module = "py_pnet.packet")]
        pub struct $name {
            data: Box<[u8]>,
        }

        impl $name {
            pub(crate) fn from_bytes(data: Box<[u8]>) -> pyo3::PyResult<Self> {
                let minimum = $view::minimum_packet_size();
                if data.len() < minimum {
                    return Err($crate::support::errors::packet_error(format!(
                        "{} needs at least {} bytes, got {}",
                        stringify!($name),
                        minimum,
                        data.len(),
                    )));
                }
                Ok(Self { data })
            }

            fn read<T>(&self, field: &str, read: impl FnOnce(&$view<'_>) -> T) -> pyo3::PyResult<T> {
                $crate::packets::declare::read_field(stringify!($name), field, || {
                    read(&$view::new(&self.data).expect("the size was checked"))
                })
            }
        }

        #[pyo3::pymethods]
        impl $name {
            /// Parse a packet from bytes. The packet keeps its own copy.
            #[staticmethod]
            #[pyo3(signature = (data, /))]
            fn parse(data: $crate::packets::declare::ByteInput) -> pyo3::PyResult<Self> {
                Self::from_bytes(data.0)
            }

            $(
                $(#[$field_meta])*
                #[getter]
                fn $field(&self) -> pyo3::PyResult<$type> {
                    self.read(stringify!($field), $read)
                }
            )+

            fn __bytes__(&self) -> std::borrow::Cow<'_, [u8]> {
                std::borrow::Cow::Borrowed(&self.data)
            }

            fn __len__(&self) -> usize {
                self.data.len()
            }

            fn __repr__(slf: &pyo3::Bound<'_, Self>) -> pyo3::PyResult<String> {
                use pyo3::types::{PyAnyMethods, PyStringMethods};
                let mut fields = Vec::new();
                $(
                    let name = stringify!($field);
                    fields.push(match slf.getattr(name) {
                        Ok(value) => format!("{name}={}", value.repr()?.to_cow()?),
                        Err(_) => format!("{name}=<malformed>"),
                    });
                )+
                Ok(format!("{}({})", stringify!($name), fields.join(", ")))
            }
        }
    };
}
