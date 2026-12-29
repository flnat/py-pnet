//! DNS messages.
//!
//! pnet counts the records of every section with the number of questions, and
//! expects every name to be a pointer. It returns wrong records for most
//! answers and panics for others. So this module finds the names and records
//! itself, and only leaves the 12 bytes at the start of a message to pnet.

use std::borrow::Cow;
use std::fmt::Write;
use std::ops::{Range, RangeInclusive};

use pnet::packet::dns::{DnsPacket, MutableDnsPacket};
use pnet::packet::{MutablePacket, Packet};
use pyo3::PyTypeInfo;
use pyo3::inspect::PyStaticExpr;
use pyo3::prelude::*;
use pyo3::types::PyString;

use crate::packets::build::{
    Build, Draft, Input, Item, ItemsInput, Length, List, PayloadInput, Room, UInt,
};
use crate::packets::declare::Items;

// Names

/// The most bytes of a name, with a length before each label and a zero at the
/// end.
const NAME_LIMIT: usize = 255;
const LABEL_LIMIT: usize = 63;

/// A name has at most 127 labels, so more jumps than this have no use.
const JUMP_LIMIT: usize = 128;

fn number(data: &[u8], at: usize) -> Option<u16> {
    let bytes = data.get(at..at + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// Reads the name at `start` and follows its pointers. Returns the whole name
/// and where the bytes after it start.
fn read_name(message: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    let mut name = Vec::new();
    let mut after = None;
    let mut jumps = 0;
    // A pointer has to go back, so that names cannot form a loop.
    let mut earliest = start;
    let mut at = start;
    loop {
        let size = usize::from(*message.get(at)?);
        match size >> 6 {
            0 => {
                let label = message.get(at..=at + size)?;
                name.extend_from_slice(label);
                at += label.len();
                if name.len() > NAME_LIMIT {
                    return None;
                }
                if size == 0 {
                    return Some((name, after.unwrap_or(at)));
                }
            }
            0b11 => {
                let target = usize::from(number(message, at)? & 0x3FFF);
                jumps += 1;
                if target >= earliest || jumps > JUMP_LIMIT {
                    return None;
                }
                after.get_or_insert(at + 2);
                earliest = target;
                at = target;
            }
            _ => return None,
        }
    }
}

/// Where the bytes after the name at `at` start, without reading the name.
fn skip_name(message: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let size = usize::from(*message.get(at)?);
        match size >> 6 {
            0 if size == 0 => return Some(at + 1),
            0 => at += 1 + size,
            0b11 => return Some(at + 2),
            _ => return None,
        }
    }
}

/// The text of a whole name. A dot inside a label, a backslash and bytes that
/// are not printable text become `\.`, `\\` and `\000`.
fn name_to_text(name: &[u8]) -> String {
    let mut text = String::new();
    let mut rest = name;
    while let Some((&size, after)) = rest.split_first().filter(|(size, _)| **size > 0) {
        if !text.is_empty() {
            text.push('.');
        }
        let (label, after) = after.split_at(size.into());
        for chunk in label.utf8_chunks() {
            for character in chunk.valid().chars() {
                if matches!(character, '.' | '\\') {
                    text.push('\\');
                    text.push(character);
                } else if character.is_control() {
                    escape(&mut text, character.encode_utf8(&mut [0; 4]).as_bytes());
                } else {
                    text.push(character);
                }
            }
            escape(&mut text, chunk.invalid());
        }
        rest = after;
    }
    if text.is_empty() { ".".into() } else { text }
}

fn escape(text: &mut String, bytes: &[u8]) {
    for byte in bytes {
        write!(text, "\\{byte:03}").expect("writing to a string cannot fail");
    }
}

fn name_from_text(text: &str) -> Result<Vec<u8>, String> {
    if text.is_empty() {
        return Err("must not be empty: the root is \".\"".into());
    }
    let mut name = Vec::new();
    let mut label = Vec::new();
    let mut end_label = |label: &mut Vec<u8>| {
        if label.is_empty() || label.len() > LABEL_LIMIT {
            return Err(format!(
                "must be a name like example.com, whose parts have 1 to {LABEL_LIMIT} bytes"
            ));
        }
        name.push(label.len() as u8);
        name.append(label);
        Ok(())
    };
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'.' if text == "." => {}
            b'.' => end_label(&mut label)?,
            b'\\' => label.push(unescape(&mut bytes).ok_or_else(|| {
                String::from("has a backslash without a character or 3 digits after it")
            })?),
            _ => label.push(byte),
        }
    }
    // A dot at the end changes nothing.
    if !label.is_empty() {
        end_label(&mut label)?;
    }
    name.push(0);
    if name.len() > NAME_LIMIT {
        return Err(format!(
            "takes {} bytes, the limit is {NAME_LIMIT}",
            name.len()
        ));
    }
    Ok(name)
}

fn unescape(bytes: &mut impl Iterator<Item = u8>) -> Option<u8> {
    let first = bytes.next()?;
    if !first.is_ascii_digit() {
        return Some(first);
    }
    let digits = String::from_utf8(vec![first, bytes.next()?, bytes.next()?]);
    digits.ok()?.parse().ok()
}

/// A name as text.
pub struct NameInput(String);

impl<'py> FromPyObject<'_, 'py> for NameInput {
    type Error = PyErr;

    const INPUT_TYPE: PyStaticExpr = PyString::TYPE_HINT;

    fn extract(object: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        Ok(Self(object.cast::<PyString>()?.to_cow()?.into_owned()))
    }
}

impl Input for NameInput {
    type Value = Vec<u8>;

    fn check(self) -> Result<Option<Vec<u8>>, String> {
        name_from_text(&self.0).map(Some)
    }
}

// Questions and records

/// A name and `FIXED` bytes of fields after it.
pub struct Entry<'a, const FIXED: usize>(Cow<'a, [u8]>);

pub type Query<'a> = Entry<'a, 4>;
pub type Response<'a> = Entry<'a, 10>;

impl<'a, const FIXED: usize> Entry<'a, FIXED> {
    pub fn new(data: &'a [u8]) -> Option<Self> {
        Some(Self(data.into()))
    }

    pub fn owned(data: Vec<u8>) -> Option<Self> {
        Some(Self(data.into()))
    }

    /// The shortest name is a single zero.
    pub const fn minimum_packet_size() -> usize {
        1 + FIXED
    }

    /// Size of the name and the fields, which can be more than there is.
    fn measure(data: &[u8]) -> Result<usize, String> {
        let mut at = 0;
        loop {
            match data.get(at) {
                None | Some(0) if at < NAME_LIMIT => return Ok(at + 1 + FIXED),
                Some(&size @ 1..=63) if at < NAME_LIMIT => at += 1 + usize::from(size),
                Some(64..) if at < NAME_LIMIT => {
                    return Err(
                        "starts with a compressed name, which only makes sense in its message: \
                         parse that with DNS"
                            .into(),
                    );
                }
                _ => return Err(format!("has a name of more than {NAME_LIMIT} bytes")),
            }
        }
    }

    /// Where the fields start.
    fn fields(&self) -> usize {
        Self::measure(&self.0).expect("the name was checked") - FIXED
    }

    fn name(&self) -> String {
        name_to_text(&self.0[..self.fields()])
    }

    fn set_name(&mut self, name: Vec<u8>) {
        let end = self.fields();
        self.0.to_mut().splice(..end, name);
    }

    fn field(&self, at: usize) -> u16 {
        number(&self.0, self.fields() + at).expect("the size was checked")
    }

    fn set_field(&mut self, at: usize, value: u16) {
        let start = self.fields() + at;
        self.0.to_mut()[start..start + 2].copy_from_slice(&value.to_be_bytes());
    }
}

impl<const FIXED: usize> Packet for Entry<'_, FIXED> {
    fn packet(&self) -> &[u8] {
        &self.0
    }

    fn payload(&self) -> &[u8] {
        &self.0[self.fields() + FIXED..]
    }
}

const TYPE: usize = 0;
const CLASS: usize = 2;
const TTL: usize = 4;
const DATA_LEN: usize = 8;
const INTERNET: u16 = 1;

packet! {
    /// One question of a DNS message.
    DNSQuery(Query, Query) {
        /// The name that the question is about, such as "example.com". The root
        /// is ".". A dot inside a label is `\.`, and other special bytes are
        /// a backslash and 3 digits.
        ///
        /// Characters outside ASCII are sent as UTF-8, which is right for mDNS.
        /// For an internet name, pass the ASCII form: "xn--mller-kva.de" for
        /// "müller.de".
        qname: String = |p| p.name(),
            NameInput => |p, v| p.set_name(v);
        /// Kind of record that is wanted. Compare with `DNSType`.
        qtype: u16 = |p| p.field(TYPE),
            UInt<u16, 16> => |p, v| p.set_field(TYPE, v);
        /// Internet by default. Compare with `DNSClass`.
        qclass(omitted): u16 = |p| p.field(CLASS),
            UInt<u16, 16> => |p, v| p.set_field(CLASS, v);
    }
}

impl Item for DNSQuery {
    fn data(&self) -> &[u8] {
        &self.data
    }
}

impl Build for DNSQuery {
    type Header = Query<'static>;

    fn measure_header(data: &[u8]) -> Result<usize, String> {
        Query::measure(data)
    }

    fn stated_size(data: &[u8]) -> Option<usize> {
        Query::measure(data).ok()
    }

    fn defaults(draft: &mut Draft<Self::Header>) {
        draft.set_field(CLASS, INTERNET);
    }

    /// Nothing follows the class.
    fn has_possible_parts(draft: &Draft<Self::Header>) -> bool {
        draft.parts.is_empty() && draft.payload_len() == 0
    }
}

packet! {
    /// One record of a DNS message, from any section but the questions.
    ///
    /// A record from a parsed message stands on its own: names that were
    /// compressed are written out, also those in `data` of the types that may
    /// have them, such as `CNAME`, `MX` and `SOA`.
    DNSResponse(Response, Response) {
        /// The name that the record belongs to, such as "example.com". The root
        /// is ".". A dot inside a label is `\.`, and other special bytes are
        /// a backslash and 3 digits.
        ///
        /// Characters outside ASCII are sent as UTF-8, which is right for mDNS.
        /// For an internet name, pass the ASCII form: "xn--mller-kva.de" for
        /// "müller.de".
        name: String = |p| p.name(),
            NameInput => |p, v| p.set_name(v);
        /// Kind of record. Compare with `DNSType`.
        rtype: u16 = |p| p.field(TYPE),
            UInt<u16, 16> => |p, v| p.set_field(TYPE, v);
        /// Internet by default. Compare with `DNSClass`.
        rclass(omitted): u16 = |p| p.field(CLASS),
            UInt<u16, 16> => |p, v| p.set_field(CLASS, v);
        /// Seconds for which the record may be kept.
        ttl(omitted): u32 = |p| u32::from(p.field(TTL)) << 16 | u32::from(p.field(TTL + 2)),
            UInt<u32, 32> => |p, v| {
                p.set_field(TTL, (v >> 16) as u16);
                p.set_field(TTL + 2, v as u16);
            };
        /// Size of `data` in bytes.
        data_len(omitted): u16 = |p| p.field(DATA_LEN),
            Option<UInt<u16, 16>> => |p, v| p.set_field(DATA_LEN, v);
        /// What the record says, in the format of its type. For an `A` record,
        /// these are the 4 bytes of an IPv4 address.
        data(omitted): Vec<u8> = |p| DNSResponse::body(p.packet()).to_vec(),
            PayloadInput => |p, v| p.put_payload(v);
    }
}

impl Item for DNSResponse {
    fn data(&self) -> &[u8] {
        &self.data
    }
}

impl Build for DNSResponse {
    type Header = Response<'static>;

    const PAYLOAD: &'static str = "data";
    const LENGTH: Option<Length> = Some(Length::OfPayload("data_len"));
    const IN_LIST: bool = true;

    fn measure_header(data: &[u8]) -> Result<usize, String> {
        Response::measure(data)
    }

    fn stated_size(data: &[u8]) -> Option<usize> {
        let length = Response::new(data)?.field(DATA_LEN);
        Some(Self::whole_header(data) + usize::from(length))
    }

    fn defaults(draft: &mut Draft<Self::Header>) {
        draft.set_field(CLASS, INTERNET);
        draft.compute("data_len");
    }

    fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
        if draft.computes("data_len") {
            let size = u16::try_from(draft.payload_len())
                .map_err(|_| draft.error("data", "is too large"))?;
            draft.set_field(DATA_LEN, size);
        }
        Ok(draft.join())
    }
}

// Messages

const HEADER_SIZE: usize = 12;
/// The name of the root, and the fields up to the length of the data.
const SMALLEST_RECORD: usize = 11;
const QUERIES: usize = 0;
const RESPONSES: usize = 1;
const AUTHORITIES: usize = 2;
const ADDITIONAL: usize = 3;
const COUNTS: [&str; 4] = [
    "query_count",
    "response_count",
    "authority_rr_count",
    "additional_rr_count",
];
const SECTIONS: [&str; 4] = ["queries", "responses", "authorities", "additional"];

/// Where the entry after the one at `at` starts.
fn skip_entry(message: &[u8], at: usize, section: usize) -> Option<usize> {
    let fields = skip_name(message, at)?;
    let end = if section == QUERIES {
        fields + 4
    } else {
        fields + 10 + usize::from(number(message, fields + DATA_LEN)?)
    };
    (end <= message.len()).then_some(end)
}

/// Where a section is in a message, by the counts in its header.
fn find_section(message: &[u8], section: usize) -> Option<Range<usize>> {
    let mut range = HEADER_SIZE..HEADER_SIZE;
    for index in 0..=section {
        range.start = range.end;
        for _ in 0..number(message, 4 + 2 * index)? {
            range.end = skip_entry(message, range.end, index)?;
        }
    }
    Some(range)
}

/// For record types whose data may have compressed names: how many bytes stand
/// before the names, and how many names there are. From RFC 3597, section 4,
/// and RFC 6762, section 18.14.
fn names_in_data(rtype: u16, data: &[u8]) -> Option<(usize, usize)> {
    match rtype {
        // NS, MD, MF, CNAME, MB, MG, MR, PTR, NXT, DNAME, NSEC
        2..=5 | 7..=9 | 12 | 30 | 39 | 47 => Some((0, 1)),
        // SOA, MINFO, RP
        6 | 14 | 17 => Some((0, 2)),
        // MX, AFSDB, RT, KX
        15 | 18 | 21 | 36 => Some((2, 1)),
        // PX
        26 => Some((2, 2)),
        // SRV
        33 => Some((6, 1)),
        // SIG
        24 => Some((18, 1)),
        // NAPTR, after 4 bytes and 3 texts that start with their size
        35 => {
            let size = |at: usize| data.get(at).map_or(data.len(), |size| usize::from(*size));
            Some(((0..3).fold(4, |at, _| at + 1 + size(at)), 1))
        }
        _ => None,
    }
}

fn read_data(message: &[u8], range: Range<usize>, rtype: u16) -> Option<Vec<u8>> {
    let whole = message.get(range.clone())?;
    // Some updates (RFC 2136) name a type without any data.
    let Some((before, names)) = names_in_data(rtype, whole).filter(|_| !whole.is_empty()) else {
        return Some(whole.to_vec());
    };
    let mut data = whole.get(..before)?.to_vec();
    let mut at = range.start + before;
    for _ in 0..names {
        let (name, after) = read_name(message, at)?;
        data.extend(name);
        at = after;
    }
    data.extend_from_slice(message.get(at..range.end)?);
    Some(data)
}

/// The question or record at `at` without compressed names, and where the next
/// one starts.
fn read_entry(message: &[u8], at: usize, section: usize) -> Option<(Vec<u8>, usize)> {
    let end = skip_entry(message, at, section)?;
    let (mut entry, fields) = read_name(message, at)?;
    if section == QUERIES {
        entry.extend_from_slice(&message[fields..end]);
    } else {
        let start = fields + 10;
        let data = read_data(message, start..end, number(message, fields)?)?;
        entry.extend_from_slice(&message[fields..fields + DATA_LEN]);
        entry.extend(u16::try_from(data.len()).ok()?.to_be_bytes());
        entry.extend(data);
    }
    Some((entry, end))
}

fn read_section(message: &[u8], range: Range<usize>, section: usize) -> Option<Vec<Vec<u8>>> {
    let mut entries = Vec::new();
    let mut at = range.start;
    while at < range.end {
        let (entry, after) = read_entry(message, at, section)?;
        entries.push(entry);
        at = after;
    }
    Some(entries)
}

/// The entries of a section. Panics if the message is malformed.
fn section<T>(message: &[u8], index: usize, own: impl Fn(Box<[u8]>) -> T) -> Items<T> {
    let range = find_section(message, index).expect("the section is complete");
    let entries = read_section(message, range, index).expect("the names are valid");
    Items(entries.into_iter().map(|entry| own(entry.into())).collect())
}

fn queries(message: &[u8]) -> Items<DNSQuery> {
    section(message, QUERIES, |data| DNSQuery { data, recipe: None })
}

fn records(message: &[u8], index: usize) -> Items<DNSResponse> {
    section(message, index, |data| DNSResponse { data, recipe: None })
}

/// Noted in a draft whose sections have no compressed names. No field has this
/// name.
const WRITTEN_OUT: &str = "(names written out)";

type DNSDraft = Draft<MutableDnsPacket<'static>>;

fn set_count(draft: &mut DNSDraft, section: usize, count: usize) {
    match u16::try_from(count) {
        Ok(count) => {
            let at = 4 + 2 * section;
            draft.packet_mut()[at..at + 2].copy_from_slice(&count.to_be_bytes());
        }
        Err(_) => draft.refuse(SECTIONS[section], "has too many entries to count"),
    }
}

/// Where a section is in the draft. None if a parsed message is malformed.
fn drafted_section(draft: &DNSDraft, section: usize) -> Option<Range<usize>> {
    let size = *draft.parts.get(section)?;
    let start = HEADER_SIZE + draft.parts[..section].iter().sum::<usize>();
    Some(start..start + size)
}

/// Replaces a section. The others lose their compression, because their
/// pointers could go to names that move or are gone.
fn put_section(draft: &mut DNSDraft, section: usize, list: List) {
    let message = [draft.packet(), draft.extension()].concat();
    let mut sections = Vec::new();
    for (index, name) in SECTIONS.iter().enumerate() {
        if index == section {
            sections.push(list.bytes.clone());
            continue;
        }
        let bytes = drafted_section(draft, index).and_then(|range| {
            if draft.computes(WRITTEN_OUT) {
                return Some(message[range].to_vec());
            }
            read_section(&message, range, index).map(|entries| entries.concat())
        });
        let Some(bytes) = bytes else {
            let problem = format!("cannot change, because {name} is malformed");
            return draft.refuse(SECTIONS[section], &problem);
        };
        sections.push(bytes);
    }
    let changed = drafted_section(draft, section).is_none_or(|old| message[old] != list.bytes);
    draft.parts = sections.iter().map(Vec::len).collect();
    draft.put_extension(sections.concat());
    draft.compute(WRITTEN_OUT);
    if draft.computes(COUNTS[section]) {
        return set_count(draft, section, list.count);
    }
    let count = number(draft.packet(), 4 + 2 * section).map_or(0, usize::from);
    let room = Room {
        field: SECTIONS[section],
        length: COUNTS[section],
        least: count,
        most: count,
        unit: "item",
    };
    if changed {
        draft.limit(list.count, room);
    }
}

fn set_bits(draft: &mut DNSDraft, byte: usize, shift: u32, value: u8) {
    let bits = &mut draft.packet_mut()[byte];
    *bits = *bits & !(0b1111 << shift) | value << shift;
}

packet! {
    /// A DNS message, as in the payload of a UDP packet to or from port 53.
    ///
    /// Over TCP, 2 bytes with the size stand before each message. Leave them
    /// out.
    ///
    /// This class does not follow pnet, which returns wrong records for most
    /// answers. py-pnet reads the four sections by their own counts, reads
    /// names with and without compression, and keeps codes that pnet does not
    /// know as numbers. Names that form a loop raise a `PacketError`.
    ///
    /// Building does not compress names. Replacing a section of a parsed
    /// message writes the names of all sections out.
    DNS(DnsPacket, MutableDnsPacket) {
        /// Number that a question and its answer share.
        id(omitted): u16 = |p| p.get_id(),
            UInt<u16, 16> => |p, v| p.set_id(v);
        /// False for a question, True for an answer.
        is_response(omitted): bool = |p| p.get_is_response() == 1,
            bool => |p, v| p.set_is_response(v.into());
        /// What the message asks for, 0 for a normal question. Compare with
        /// `DNSOpcode`.
        opcode(omitted): u8 = |p| p.packet()[2] >> 3 & 0b1111,
            UInt<u8, 4> => |p, v| set_bits(p, 2, 3, v);
        /// Whether the server is responsible for the name.
        is_authoritative(omitted): bool = |p| p.get_is_authoriative() == 1,
            bool => |p, v| p.set_is_authoriative(v.into());
        /// Whether the answer was too long. The whole answer is available over
        /// TCP.
        is_truncated(omitted): bool = |p| p.get_is_truncated() == 1,
            bool => |p, v| p.set_is_truncated(v.into());
        /// Whether the server should ask other servers.
        is_recursion_desirable(omitted): bool = |p| p.get_is_recursion_desirable() == 1,
            bool => |p, v| p.set_is_recursion_desirable(v.into());
        /// Whether the server can ask other servers.
        is_recursion_available(omitted): bool = |p| p.get_is_recursion_available() == 1,
            bool => |p, v| p.set_is_recursion_available(v.into());
        /// Reserved bit, zero by default.
        zero_reserved(omitted): bool = |p| p.get_zero_reserved() == 1,
            bool => |p, v| p.set_zero_reserved(v.into());
        /// Whether the server checked the answer with DNSSEC (AD).
        is_answer_authenticated(omitted): bool = |p| p.get_is_answer_authenticated() == 1,
            bool => |p, v| p.set_is_answer_authenticated(v.into());
        /// Whether the server should leave out the DNSSEC check (CD).
        is_non_authenticated_data(omitted): bool = |p| p.get_is_non_authenticated_data() == 1,
            bool => |p, v| p.set_is_non_authenticated_data(v.into());
        /// Whether it worked, 0 for yes. Compare with `DNSRetcode`.
        rcode(omitted): u8 = |p| p.packet()[3] & 0b1111,
            UInt<u8, 4> => |p, v| set_bits(p, 3, 0, v);
        /// Number of entries in `queries`.
        query_count(omitted): u16 = |p| p.get_query_count(),
            Option<UInt<u16, 16>> => |p, v| p.set_query_count(v);
        /// Number of entries in `responses`.
        response_count(omitted): u16 = |p| p.get_response_count(),
            Option<UInt<u16, 16>> => |p, v| p.set_response_count(v);
        /// Number of entries in `authorities`.
        authority_rr_count(omitted): u16 = |p| p.get_authority_rr_count(),
            Option<UInt<u16, 16>> => |p, v| p.set_authority_rr_count(v);
        /// Number of entries in `additional`.
        additional_rr_count(omitted): u16 = |p| p.get_additional_rr_count(),
            Option<UInt<u16, 16>> => |p, v| p.set_additional_rr_count(v);
        /// The questions.
        queries(omitted): Items<DNSQuery> = |p| queries(p.packet()),
            ItemsInput<DNSQuery> => |p, v| put_section(p, QUERIES, v);
        /// The records that answer the questions.
        responses(omitted): Items<DNSResponse> = |p| records(p.packet(), RESPONSES),
            ItemsInput<DNSResponse> => |p, v| put_section(p, RESPONSES, v);
        /// The records that name the responsible servers.
        authorities(omitted): Items<DNSResponse> = |p| records(p.packet(), AUTHORITIES),
            ItemsInput<DNSResponse> => |p, v| put_section(p, AUTHORITIES, v);
        /// More records, such as addresses of servers and the options of EDNS.
        additional(omitted): Items<DNSResponse> = |p| records(p.packet(), ADDITIONAL),
            ItemsInput<DNSResponse> => |p, v| put_section(p, ADDITIONAL, v);
        /// The bytes after the last record, usually none.
        payload(omitted): Vec<u8> = |p| {
                let last = find_section(p.packet(), ADDITIONAL).expect("the message is complete");
                p.packet()[last.end..].to_vec()
            },
            PayloadInput => |p, v| {
                if p.parts.is_empty() {
                    return p.refuse("payload", "cannot change, because the message is malformed");
                }
                p.put_payload(v);
            };
    }
}

/// How many entries a section of a pickled message can have. None if it does
/// not consist of whole entries.
fn count_entries(draft: &DNSDraft, section: usize) -> Option<RangeInclusive<usize>> {
    let message = [draft.packet(), draft.extension()].concat();
    let range = drafted_section(draft, section)?;
    let bytes = message.get(range.clone())?;
    let written_out = draft.computes(WRITTEN_OUT);
    if written_out && section != QUERIES && !bytes.is_empty() {
        // Building accepts records with a wrong length, so only the first one
        // has a known place.
        Response::measure(bytes).ok()?;
        return Some(1..=bytes.len() / SMALLEST_RECORD);
    }
    let (mut at, mut count) = (range.start, 0);
    while at < range.end {
        at = if written_out {
            at + Query::measure(&message[at..range.end]).ok()?
        } else {
            skip_entry(&message, at, section)?
        };
        count += 1;
    }
    (at == range.end).then_some(count..=count)
}

impl Build for DNS {
    type Header = MutableDnsPacket<'static>;

    const MARK: Option<&'static str> = Some(WRITTEN_OUT);

    fn defaults(draft: &mut DNSDraft) {
        draft.parts = vec![0; SECTIONS.len()];
        draft.compute(WRITTEN_OUT);
        for count in COUNTS {
            draft.compute(count);
        }
    }

    fn extension_size(data: &[u8]) -> usize {
        Self::parts(data).iter().sum()
    }

    /// Empty if the message is malformed.
    fn parts(data: &[u8]) -> Vec<usize> {
        let sections = 0..SECTIONS.len();
        sections
            .map(|section| find_section(data, section).map(|range| range.len()))
            .collect::<Option<_>>()
            .unwrap_or_default()
    }

    fn accepts_extension(_size: usize) -> bool {
        true
    }

    fn has_possible_parts(draft: &DNSDraft) -> bool {
        if draft.parts.is_empty() {
            // A malformed message, where nothing can be computed.
            let computes = |field: &&str| draft.computes(field);
            return draft.extension_len() == 0
                && !COUNTS.iter().chain([&WRITTEN_OUT]).any(computes);
        }
        let mut parts = draft.parts.iter();
        let size = parts.try_fold(0_usize, |sum, part| sum.checked_add(*part));
        let counted = |section| {
            count_entries(draft, section).is_some_and(|possible| {
                let count = number(draft.packet(), 4 + 2 * section).map_or(0, usize::from);
                !draft.computes(COUNTS[section]) || possible.contains(&count)
            })
        };
        // A message that ends too early has no sections, so it isn't cut off.
        !draft.cut_off
            && draft.parts.len() == SECTIONS.len()
            && size == Some(draft.extension_len())
            && (0..SECTIONS.len()).all(counted)
    }

    fn finish(draft: &mut DNSDraft) -> PyResult<Vec<u8>> {
        for section in 0..SECTIONS.len() {
            if draft.requested(COUNTS[section]) && !draft.passed(SECTIONS[section]) {
                let message = [draft.packet(), draft.extension()].concat();
                let count = drafted_section(draft, section)
                    .and_then(|range| read_section(&message, range, section))
                    .map(|entries| entries.len());
                let Some(count) = count else {
                    let problem =
                        format!("cannot count, because {} is malformed", SECTIONS[section]);
                    return Err(draft.error(COUNTS[section], &problem));
                };
                set_count(draft, section, count);
            }
            draft.accepted()?;
        }
        Ok(draft.join())
    }
}
