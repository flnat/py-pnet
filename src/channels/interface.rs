use std::collections::HashMap;
use std::ffi::OsStr;
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;

use pnet::datalink;
use pnet::ipnetwork::IpNetwork;
use pnet::util::MacAddr;
use pyo3::exceptions::PyValueError;
use pyo3::inspect::PyStaticExpr;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyTuple};
use pyo3::{type_hint_identifier, type_hint_union};

use super::errors::os_error;
use crate::packets::declare::{Items, reduce};
use crate::support::address::MACAddress;
use crate::support::errors::read_state;

/// What macOS reports instead of a hardware address.
const HIDDEN_BY_MACOS: MacAddr = MacAddr(2, 0, 0, 0, 0, 0);

/// A network interface, as it was when `interfaces` listed it.
#[pyclass(frozen, eq, hash, module = "pnet.datalink")]
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct NetworkInterface(datalink::NetworkInterface);

impl NetworkInterface {
    pub fn pnet(&self) -> &datalink::NetworkInterface {
        &self.0
    }
}

#[pymethods]
impl NetworkInterface {
    /// Name, such as "eth0" or "lo".
    #[getter]
    pub fn name(&self) -> &OsStr {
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

    fn __copy__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    fn __deepcopy__(slf: Py<Self>, _memo: &Bound<'_, PyAny>) -> Py<Self> {
        slf
    }

    fn __reduce__<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyAny>> {
        let datalink::NetworkInterface {
            name,
            index,
            mac,
            ips,
            flags,
            ..
        } = &slf.get().0;
        let name = PyBytes::new(slf.py(), name.as_bytes());
        let mac = mac.map(|mac| mac.octets());
        let ips: Vec<_> = ips.iter().map(IpNetwork::to_string).collect();
        reduce(
            slf.py(),
            "_load_interface",
            (name, *index, mac, ips, *flags),
        )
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

/// Name, index, hardware address, IP addresses and flags of an interface.
type State = (Vec<u8>, u32, Option<[u8; 6]>, Vec<String>, u32);

/// Load a pickled network interface. For `pickle` only.
#[pyfunction]
#[pyo3(signature = (*state: "object"))]
pub fn _load_interface(state: &Bound<'_, PyTuple>) -> PyResult<NetworkInterface> {
    let state = read_state(state.as_any().as_borrowed())?;
    state.and_then(load).map(NetworkInterface).ok_or_else(|| {
        PyValueError::new_err(
            "the network interface cannot be loaded, because the pickle is damaged",
        )
    })
}

/// None if there can be no such interface.
fn load((name, index, mac, ips, flags): State) -> Option<datalink::NetworkInterface> {
    let ips = ips
        .iter()
        .map(|ip| ip.parse().ok())
        .collect::<Option<_>>()?;
    // pnet panics on macOS if the name is longer than the system allows.
    let valid = (1..libc::IFNAMSIZ).contains(&name.len()) && !name.contains(&0) && index != 0;
    valid.then(|| datalink::NetworkInterface {
        // SAFETY: pnet does the same with every name that it finds, and nothing
        // reads the name as text.
        name: unsafe { String::from_utf8_unchecked(name) },
        description: String::new(),
        index,
        mac: mac.map(MacAddr::from),
        ips,
        flags,
    })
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
    py.detach(list).map_err(|error| os_error(py, &error))
}

pub fn list() -> io::Result<Vec<NetworkInterface>> {
    let found = datalink::interfaces();
    // Every computer has a loopback interface. pnet returns nothing if the
    // system call failed.
    if found.is_empty() {
        return Err(io::Error::last_os_error());
    }
    Ok(tidy(found, &hardware_addresses()?))
}

/// Corrects what pnet found.
fn tidy(
    found: Vec<datalink::NetworkInterface>,
    macs: &HashMap<u32, MacAddr>,
) -> Vec<NetworkInterface> {
    let mut kept: Vec<NetworkInterface> = Vec::new();
    for mut interface in found {
        // pnet looks up the index later, and gets 0 if the interface is gone.
        if interface.index == 0 {
            continue;
        }
        // On Linux, an address with a label such as "eth0:1" looks like another
        // interface, after the real one.
        if let Some(real) = kept.iter_mut().find(|real| real.0.index == interface.index) {
            real.0.ips.append(&mut interface.ips);
            continue;
        }
        // pnet reads 6 bytes, however long the hardware address is.
        interface.mac = macs.get(&interface.index).copied();
        kept.push(NetworkInterface(interface));
    }
    kept
}

/// The hardware addresses with 6 bytes, by the index of their interface.
fn hardware_addresses() -> io::Result<HashMap<u32, MacAddr>> {
    let mut list = MaybeUninit::uninit();
    // SAFETY: `getifaddrs` writes a list to the pointer, or fails.
    if unsafe { libc::getifaddrs(list.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `getifaddrs` did not fail.
    let list = unsafe { list.assume_init() };
    let mut found = HashMap::new();
    let mut entry = list;
    // SAFETY: the entries and their addresses are valid until `freeifaddrs`.
    while let Some(current) = unsafe { entry.as_ref() } {
        if !current.ifa_addr.is_null() {
            found.extend(unsafe { hardware_address(current.ifa_addr) });
        }
        entry = current.ifa_next;
    }
    // SAFETY: the list comes from `getifaddrs` and is not used any more.
    unsafe { libc::freeifaddrs(list) };
    Ok(found)
}

/// # Safety
///
/// `address` points to a socket address of the kind that its family says.
#[cfg(target_os = "linux")]
unsafe fn hardware_address(address: *const libc::sockaddr) -> Option<(u32, MacAddr)> {
    if i32::from(unsafe { (*address).sa_family }) != libc::AF_PACKET {
        return None;
    }
    let link = unsafe { &*address.cast::<libc::sockaddr_ll>() };
    let [a, b, c, d, e, f, ..] = link.sll_addr;
    let index = u32::try_from(link.sll_ifindex).ok()?;
    (link.sll_halen == 6).then_some((index, MacAddr(a, b, c, d, e, f)))
}

/// # Safety
///
/// `address` points to as many bytes as its first byte says.
#[cfg(not(target_os = "linux"))]
unsafe fn hardware_address(address: *const libc::sockaddr) -> Option<(u32, MacAddr)> {
    let length = usize::from(unsafe { (*address).sa_len });
    let bytes = unsafe { std::slice::from_raw_parts(address.cast::<u8>(), length) };
    link_address(bytes)
}

/// Reads a `sockaddr_dl`: length, family, index, type, sizes of the name, the
/// address and the selector, then the name and the address.
#[cfg(not(target_os = "linux"))]
fn link_address(bytes: &[u8]) -> Option<(u32, MacAddr)> {
    let (&[_, family, i, j, _, name, size, _], data) = bytes.split_first_chunk()?;
    if i32::from(family) != libc::AF_LINK || size != 6 {
        return None;
    }
    let &[a, b, c, d, e, f] = data.get(usize::from(name)..)?.first_chunk()?;
    let index = u16::from_ne_bytes([i, j]);
    Some((index.into(), MacAddr(a, b, c, d, e, f)))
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
        let names: Vec<_> = tidy(found, &HashMap::new())
            .into_iter()
            .map(|interface| interface.0.name)
            .collect();
        assert_eq!(names, ["lo"]);
    }

    #[test]
    fn a_labelled_address_belongs_to_the_real_interface() {
        let found = vec![
            interface(b"eth0", 2, None),
            interface(b"eth1", 3, None),
            interface(b"eth0:1", 2, None),
        ];
        let kept = tidy(found, &HashMap::new());
        let sizes: Vec<_> = kept.iter().map(|i| (&*i.0.name, i.0.ips.len())).collect();
        assert_eq!(sizes, [("eth0", 2), ("eth1", 1)]);
    }

    #[test]
    fn only_a_hardware_address_from_the_system_counts() {
        let made_up = Some(MacAddr(9, 9, 9, 9, 9, 9));
        let real = MacAddr(2, 0, 0, 0, 0, 1);
        let found = vec![interface(b"tun0", 2, made_up), interface(b"eth0", 3, None)];
        let kept = tidy(found, &HashMap::from([(3, real)]));
        assert!(kept[0].mac().is_none());
        assert!(kept[1].mac() == Some(real.into()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_only_hardware_addresses_with_6_bytes() {
        let read = |size| {
            // SAFETY: all fields are numbers.
            let mut link: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            link.sll_family = libc::AF_PACKET as u16;
            link.sll_ifindex = 7;
            link.sll_halen = size;
            link.sll_addr = [2, 0, 0, 0, 0, 1, 9, 9];
            unsafe { hardware_address((&raw const link).cast()) }
        };
        assert_eq!(read(6), Some((7, MacAddr(2, 0, 0, 0, 0, 1))));
        // No address, a SIT tunnel and InfiniBand.
        for size in [0, 4, 20] {
            assert_eq!(read(size), None);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn reads_only_hardware_addresses_with_6_bytes() {
        let entry = |name: &[u8], address: &[u8]| {
            let mut entry = vec![0, libc::AF_LINK as u8, 7, 0, 0];
            entry.extend([name.len() as u8, address.len() as u8, 0]);
            entry.extend([name, address].concat());
            entry.resize(entry.len().max(20), 0);
            entry[0] = entry.len() as u8;
            entry
        };
        let mac = [2, 0, 0, 0, 0, 1];
        let expected = Some((7, MacAddr(2, 0, 0, 0, 0, 1)));
        assert_eq!(link_address(&entry(b"en0", &mac)), expected);
        assert_eq!(link_address(&entry(b"a-long-name0", &mac)), expected);
        // pnet reads past the end of such an entry.
        assert_eq!(link_address(&entry(b"utun100", b"")), None);
        assert_eq!(link_address(&entry(b"fw0", &[1; 8])), None);
        let mut cut_off = entry(b"a-long-name0", &mac);
        cut_off.pop();
        assert_eq!(link_address(&cut_off), None);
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
