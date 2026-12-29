use std::hash::Hash;

use pnet::util::MacAddr;
use pyo3::exceptions::PyValueError;
use pyo3::inspect::PyStaticExpr;
use pyo3::prelude::*;
use pyo3::type_hint_union;

use super::errors::wrong_type;

/// A 48-bit link-layer address.
#[pyclass(frozen, eq, ord, hash, module = "pnet.packet")]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MACAddress([u8; 6]);

impl From<MacAddr> for MACAddress {
    fn from(address: MacAddr) -> Self {
        Self(address.octets())
    }
}

impl From<MACAddress> for MacAddr {
    fn from(address: MACAddress) -> Self {
        address.0.into()
    }
}

impl MACAddress {
    pub fn parse(text: &str) -> Option<Self> {
        parse(text).map(Self)
    }
}

pub enum MACAddressInput {
    Text(String),
    Octets(Vec<u8>),
}

impl<'py> FromPyObject<'_, 'py> for MACAddressInput {
    type Error = PyErr;

    const INPUT_TYPE: PyStaticExpr = type_hint_union!(
        &<String as FromPyObject<'_, '_>>::INPUT_TYPE,
        &<Vec<u8> as FromPyObject<'_, '_>>::INPUT_TYPE
    );

    fn extract(object: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        if let Ok(text) = object.extract() {
            return Ok(Self::Text(text));
        }
        object
            .extract()
            .map(Self::Octets)
            .map_err(|_| wrong_type("text like 02:00:00:00:00:01 or 6 bytes", object))
    }
}

#[pymethods]
impl MACAddress {
    /// Accepts text such as "02:00:00:00:00:01", or 6 bytes.
    #[new]
    #[pyo3(signature = (address, /))]
    fn new(address: MACAddressInput) -> PyResult<Self> {
        match address {
            MACAddressInput::Octets(octets) => {
                octets.try_into().map(Self).map_err(|octets: Vec<u8>| {
                    PyValueError::new_err(format!(
                        "a MAC address has 6 bytes, got {}",
                        octets.len()
                    ))
                })
            }
            MACAddressInput::Text(text) => Self::parse(&text).ok_or_else(|| {
                PyValueError::new_err(format!(
                    "{text:?} is not a MAC address like 02:00:00:00:00:01"
                ))
            }),
        }
    }

    fn __str__(&self) -> String {
        let [a, b, c, d, e, f] = self.0;
        format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
    }

    fn __repr__(&self) -> String {
        format!("MACAddress('{}')", self.__str__())
    }

    fn __bytes__(&self) -> [u8; 6] {
        self.0
    }
}

fn parse(text: &str) -> Option<[u8; 6]> {
    let mut octets = [0; 6];
    let mut parts = text.split(':');
    for octet in &mut octets {
        let part = parts.next()?;
        // from_str_radix alone would also accept a sign, such as "+f".
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        *octet = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(octets)
}
