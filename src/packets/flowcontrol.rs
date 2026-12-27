use pnet::packet::Packet;
use pnet::packet::flowcontrol::{
    FlowControlOpcode, FlowControlOpcodes, FlowControlPacket, MutableFlowControlPacket,
};

use crate::packets::build::{Build, Draft, PayloadInput, UInt};

packet! {
    /// An Ethernet pause request. It follows an Ethernet header with the
    /// EtherType `FLOW_CONTROL`.
    FlowControl(FlowControlPacket, MutableFlowControlPacket) {
        /// Kind of request, pause by default. Compare with `FlowControlOpcode`.
        command(omitted): u16 = |p| p.get_command().0,
            UInt<u16, 16> => |p, v| p.set_command(FlowControlOpcode(v));
        /// How long to pause, in units of 512 bit times. 0 ends a pause.
        quanta: u16 = |p| p.get_quanta(),
            UInt<u16, 16> => |p, v| p.set_quanta(v);
        /// Everything after the time, usually zeros that fill up the frame.
        payload(omitted): Vec<u8> = |p| p.payload().to_vec(),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

impl Build for FlowControl {
    type Header = MutableFlowControlPacket<'static>;

    fn defaults(draft: &mut Draft<Self::Header>) {
        draft.set_command(FlowControlOpcodes::Pause);
    }
}
