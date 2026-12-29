use pnet::packet::Packet;
use pnet::packet::usbpcap::{MutableUsbPcapPacket, UsbPcapFunction, UsbPcapPacket, UsbPcapStatus};
use pyo3::PyResult;

use crate::packets::build::{Build, Draft, Length, PayloadInput, UInt};

packet! {
    /// A USB transfer captured with USBPcap on Windows (link type 249 in a pcap
    /// file).
    USBPcap(UsbPcapPacket, MutableUsbPcapPacket) {
        /// Size of the header in bytes, including `header_payload`.
        header_length(omitted): u16 = |p| p.get_header_length(),
            Option<UInt<u16, 16>> => |p, v| p.set_header_length(v);
        /// Number that a request and its answer share.
        irp_id(omitted): u64 = |p| p.get_irp_id(),
            UInt<u64, 64> => |p, v| p.set_irp_id(v);
        /// Windows status code of the transfer, 0 for success.
        status(omitted): u32 = |p| p.get_status().0,
            UInt<u32, 32> => |p, v| p.set_status(UsbPcapStatus(v));
        /// Windows function code of the request.
        function: u16 = |p| p.get_function().0,
            UInt<u16, 16> => |p, v| p.set_function(UsbPcapFunction(v));
        /// Reserved bits before `pdo_to_fdo`, zero by default.
        reserved_info(omitted): u8 = |p| p.get_reserved_info(),
            UInt<u8, 7> => |p, v| p.set_reserved_info(v);
        /// True for an answer, on its way from the device object back to the
        /// driver, and False for a request.
        pdo_to_fdo(omitted): bool = |p| p.get_pdo_to_fdo() == 1,
            bool => |p, v| p.set_pdo_to_fdo(v.into());
        /// Number of the root hub.
        bus: u16 = |p| p.get_bus(),
            UInt<u16, 16> => |p, v| p.set_bus(v);
        /// Address of the device on the bus.
        device: u16 = |p| p.get_device(),
            UInt<u16, 16> => |p, v| p.set_device(v);
        /// True if the data goes from the device to the host.
        direction(omitted): bool = |p| p.get_direction() == 1,
            bool => |p, v| p.set_direction(v.into());
        /// Reserved bits before `endpoint`, zero by default.
        reserved_endpoint(omitted): u8 = |p| p.get_reserved_endpoint(),
            UInt<u8, 3> => |p, v| p.set_reserved_endpoint(v);
        /// Number of the endpoint on the device.
        endpoint: u8 = |p| p.get_endpoint(),
            UInt<u8, 4> => |p, v| p.set_endpoint(v);
        /// 0 for an isochronous transfer, 1 for an interrupt, 2 for a control
        /// and 3 for a bulk transfer.
        transfer: u8 = |p| p.get_transfer(),
            UInt<u8, 8> => |p, v| p.set_transfer(v);
        /// Size of the payload in bytes.
        data_length(omitted): u32 = |p| p.get_data_length(),
            Option<UInt<u32, 32>> => |p, v| p.set_data_length(v);
        /// The rest of the header, which depends on the kind of transfer.
        header_payload(omitted): Vec<u8> = |p| p.get_header_payload(),
            PayloadInput => |p, v| p.put_extension(v);
        /// The data of the transfer, up to `data_length`.
        payload(omitted): Vec<u8> = |p| {
                // pnet would return bytes of the header itself.
                let size = usize::from(p.get_header_length());
                assert!(size >= USBPcap::header_size(), "impossible header length");
                p.payload().to_vec()
            },
            PayloadInput => |p, v| p.put_payload(v);
    }
}

impl Build for USBPcap {
    type Header = MutableUsbPcapPacket<'static>;

    const LENGTH: Option<Length> = Some(Length::OfPayload("data_length"));
    const HEADER_LENGTH: Option<(&'static str, &'static str)> =
        Some(("header_payload", "header_length"));

    fn defaults(draft: &mut Draft<Self::Header>) {
        draft.compute("header_length");
        draft.compute("data_length");
    }

    fn extension_size(data: &[u8]) -> usize {
        UsbPcapPacket::new(data).map_or(0, |p| {
            usize::from(p.get_header_length()).saturating_sub(Self::header_size())
        })
    }

    fn stated_size(data: &[u8]) -> Option<usize> {
        let packet = UsbPcapPacket::new(data)?;
        let header = usize::from(packet.get_header_length());
        let whole = header.saturating_add(packet.get_data_length() as usize);
        (header >= Self::header_size()).then_some(whole)
    }

    fn accepts_extension(_size: usize) -> bool {
        true
    }

    fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
        if draft.computes("header_length") {
            let length = u16::try_from(draft.header_len())
                .map_err(|_| draft.error("header_payload", "is too large"))?;
            draft.set_header_length(length);
        }
        if draft.computes("data_length") {
            let length = u32::try_from(draft.payload_len())
                .map_err(|_| draft.error("payload", "is too large"))?;
            draft.set_data_length(length);
        }
        Ok(draft.join())
    }
}
