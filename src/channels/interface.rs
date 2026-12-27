use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;

use pnet::datalink;
use pnet::ipnetwork::IpNetwork;
use pnet::util::MacAddr;
use pyo3::inspect::PyStaticExpr;
use pyo3::prelude::*;
use pyo3::{type_hint_identifier, type_hint_union};

use super::errors::os_error;
use crate::packets::declare::Items;
use crate::support::address::MACAddress;

/// What macOS reports instead of a hardware address.
const HIDDEN_BY_MACOS: MacAddr = MacAddr(2, 0, 0, 0, 0, 0);

/// A network interface, as it was when `interfaces` listed it.
#[pyclass(frozen, eq, hash, module = "pnet.datalink")]
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct NetworkInterface(datalink::NetworkInterface);

#[pymethods]
impl NetworkInterface {
    /// Name, such as "eth0" or "lo".
    #[getter]
    fn name(&self) -> &OsStr {
        // Linux allows names that are not UTF-8, and pnet does not check them.
        OsStr::from_bytes(self.0.name.as_bytes())
    }

    /// Number that the operating system gave to the interface.
    #[getter]
    fn index(&self) -> u32 {
        self.0.index
    }

    /// Hardware address. `None` if the interface has none, such as a loopback
    /// interface, and on macOS, which hides it.
    #[getter]
    fn mac(&self) -> Option<MACAddress> {
        let mac = self.0.mac?;
        let hidden = cfg!(target_os = "macos") && mac == HIDDEN_BY_MACOS;
        (!mac.is_zero() && !hidden).then(|| mac.into())
    }

    /// IP addresses, each with the size of its network.
    #[getter]
    fn ips(&self) -> Items<Address> {
        Items(self.0.ips.iter().copied().map(Address).collect())
    }

    /// Flags as a number. Their meaning depends on the operating system.
    #[getter]
    fn flags(&self) -> u32 {
        self.0.flags
    }

    /// Whether the interface is switched on.
    #[getter]
    fn is_up(&self) -> bool {
        self.0.is_up()
    }

    /// Whether the interface is ready to send, for example with a cable plugged
    /// in.
    #[getter]
    fn is_running(&self) -> bool {
        self.0.is_running()
    }

    /// Whether the interface leads back to this computer.
    #[getter]
    fn is_loopback(&self) -> bool {
        self.0.is_loopback()
    }

    /// Whether the interface can send to every computer on its network at once.
    #[getter]
    fn is_broadcast(&self) -> bool {
        self.0.is_broadcast()
    }

    /// Whether the interface can send to a group of computers.
    #[getter]
    fn is_multicast(&self) -> bool {
        self.0.is_multicast()
    }

    /// Whether only one other computer is at the other end, as in a tunnel.
    #[getter]
    fn is_point_to_point(&self) -> bool {
        self.0.is_point_to_point()
    }

    /// Whether the driver has a signal, for example from a cable. `None` on
    /// macOS, which does not report it.
    #[getter]
    fn is_lower_up(&self) -> Option<bool> {
        #[cfg(target_os = "linux")]
        return Some(self.0.is_lower_up());
        #[cfg(not(target_os = "linux"))]
        None
    }

    /// Whether the interface waits for an event before it can send, for example
    /// for a login. `None` on macOS, which does not report it.
    #[getter]
    fn is_dormant(&self) -> Option<bool> {
        #[cfg(target_os = "linux")]
        return Some(self.0.is_dormant());
        #[cfg(not(target_os = "linux"))]
        None
    }

    fn __repr__(&self) -> String {
        let ips: Vec<_> = self.0.ips.iter().map(IpNetwork::to_string).collect();
        format!(
            "<NetworkInterface {:?} index={} ips=[{}]>",
            self.name(),
            self.0.index,
            ips.join(", ")
        )
    }
}

/// An IP address with the size of its network.
struct Address(IpNetwork);

impl<'py> IntoPyObject<'py> for Address {
    type Target = PyAny;
    type Output = Bound<'py, PyAny>;
    type Error = PyErr;

    const OUTPUT_TYPE: PyStaticExpr = type_hint_union!(
        type_hint_identifier!("ipaddress", "IPv4Interface"),
        type_hint_identifier!("ipaddress", "IPv6Interface")
    );

    fn into_pyobject(self, py: Python<'py>) -> PyResult<Self::Output> {
        py.import("ipaddress")?
            .call_method1("ip_interface", (self.0.to_string(),))
    }
}

/// List the network interfaces of this computer. This needs no root.
#[pyfunction]
pub fn interfaces(py: Python<'_>) -> PyResult<Vec<NetworkInterface>> {
    py.detach(|| {
        let found = datalink::interfaces();
        // Every computer has a loopback interface. pnet returns nothing if the
        // system call failed.
        if found.is_empty() {
            return Err(io::Error::last_os_error());
        }
        Ok(existing(found))
    })
    .map_err(|error| os_error(py, &error))
}

/// pnet looks up the index later, and gets 0 if the interface is gone by then.
fn existing(found: Vec<datalink::NetworkInterface>) -> Vec<NetworkInterface> {
    found
        .into_iter()
        .filter(|interface| interface.index != 0)
        .map(NetworkInterface)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channels::testing::attach;

    fn interface(name: &[u8], index: u32, mac: Option<MacAddr>) -> datalink::NetworkInterface {
        datalink::NetworkInterface {
            // SAFETY: pnet does the same with every name that it finds.
            name: unsafe { String::from_utf8_unchecked(name.to_vec()) },
            description: String::new(),
            index,
            mac,
            ips: vec!["192.0.2.1/24".parse().unwrap()],
            flags: 0,
        }
    }

    #[test]
    fn a_missing_or_hidden_hardware_address_is_none() {
        let mac = |mac| NetworkInterface(interface(b"eth0", 2, mac)).mac();
        assert!(mac(None).is_none());
        assert!(mac(Some(MacAddr::zero())).is_none());
        assert_eq!(
            mac(Some(HIDDEN_BY_MACOS)).is_none(),
            cfg!(target_os = "macos")
        );
        let real = MacAddr(2, 0, 0, 0, 0, 1);
        assert!(mac(Some(real)) == Some(real.into()));
    }

    #[test]
    fn an_interface_that_is_gone_is_not_listed() {
        let found = vec![interface(b"gone", 0, None), interface(b"lo", 1, None)];
        let names: Vec<_> = existing(found).into_iter().map(|i| i.0.name).collect();
        assert_eq!(names, ["lo"]);
    }

    #[test]
    fn a_name_that_is_not_utf8_reads_like_in_the_socket_module() {
        attach(|py| {
            let interface = Bound::new(py, NetworkInterface(interface(b"eth\xff", 2, None)));
            let name = interface.unwrap().getattr("name").unwrap();
            let expected = py
                .import("os")
                .and_then(|os| os.call_method1("fsdecode", (&b"eth\xff"[..],)));
            assert!(name.eq(expected.unwrap()).unwrap());
        });
    }
}
