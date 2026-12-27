use pnet::packet::Packet;
use pnet::packet::udp::{MutableUdpPacket, UdpPacket, ipv4_checksum, ipv6_checksum};
use pyo3::PyResult;

use crate::packets::build::{Build, Draft, PayloadInput, UInt};

packet! {
    /// A UDP datagram.
    ///
    /// The checksum covers the IP addresses, so building leaves it at zero,
    /// which means "no checksum". Call `with_checksum` to fill it in.
    UDP(UdpPacket, MutableUdpPacket, with_checksum) {
        /// Port of the sender.
        source: u16 = |p| p.get_source(),
            UInt<u16, 16> => |p, v| p.set_source(v);
        /// Port of the receiver.
        destination: u16 = |p| p.get_destination(),
            UInt<u16, 16> => |p, v| p.set_destination(v);
        /// Size of the header and payload in bytes.
        length(omitted): u16 = |p| p.get_length(),
            Option<UInt<u16, 16>> => |p, v| p.set_length(v);
        /// Checksum as it is in the datagram.
        checksum(omitted): u16 = |p| p.get_checksum(),
            Option<UInt<u16, 16>> => |p, v| p.set_checksum(v);
        /// Everything after the header, even beyond `length`. The checksum
        /// covers only the bytes that `length` counts.
        payload(omitted): Vec<u8> = |p| p.payload().to_vec(),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

impl Build for UDP {
    type Header = MutableUdpPacket<'static>;

    fn defaults(draft: &mut Draft<Self::Header>) {
        draft.compute("length");
        draft.compute("checksum");
    }

    fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
        draft.check_size("payload", u16::MAX.into())?;
        if draft.computes("length") {
            let length = draft.fit("length", draft.size())?;
            draft.set_length(length);
        }
        let mut data = draft.join();
        if draft.computes("checksum") {
            // Receivers sum the bytes that the length counts. If it cannot be
            // right, the sum covers everything there is.
            let length = draft.get_length().into();
            let counted = data.get(..length).unwrap_or(&data);
            let datagram = UdpPacket::new(counted)
                .or_else(|| UdpPacket::new(&data))
                .expect("the header is complete");
            let sum = draft.checksum_over_addresses(
                |source, destination| ipv4_checksum(&datagram, source, destination),
                |source, destination| ipv6_checksum(&datagram, source, destination),
            )?;
            let mut packet = MutableUdpPacket::new(&mut data).expect("the header is complete");
            // Zero means "no checksum", so RFC 768 sends a computed zero as ones.
            packet.set_checksum(match sum {
                Some(0) => u16::MAX,
                Some(sum) => sum,
                None => 0,
            });
        }
        Ok(data)
    }
}
