//! Building and editing packets.
//!
//! A packet is taken apart into a [`Draft`], changed, and joined again. The
//! draft works on bytes, so an edit keeps everything that it does not name.

use std::marker::PhantomData;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::{Deref, DerefMut};

use pyo3::conversion::FromPyObjectOwned;
use pyo3::exceptions::{PyOverflowError, PyTypeError};
use pyo3::inspect::PyStaticExpr;
use pyo3::prelude::*;
use pyo3::pyclass::boolean_struct::True;
use pyo3::types::{PyBytes, PyString};
use pyo3::{PyClass, PyTypeInfo, type_hint_identifier, type_hint_subscript, type_hint_union};

use crate::packets::declare::ByteInput;
use crate::support::address::MACAddress;
use crate::support::errors::{explain, packet_error, wrong_type};

/// How a packet was built, so that `replace` can build it again.
pub struct Recipe {
    header: usize,
    extension: usize,
    parts: Vec<usize>,
    computed: Vec<&'static str>,
    addresses: Option<(IpAddr, IpAddr)>,
    cut_off: bool,
}

impl Recipe {
    /// For parsed packets: every field counts as passed by the caller.
    pub fn parsed(header: usize, extension: usize, parts: Vec<usize>) -> Self {
        Self {
            header,
            extension,
            parts,
            computed: Vec::new(),
            addresses: None,
            cut_off: false,
        }
    }

    pub fn save(&self) -> SavedRecipe {
        let computed = self.computed.iter().map(|name| name.to_string()).collect();
        let parts = self.parts.clone();
        let text =
            |(source, destination): (IpAddr, IpAddr)| (source.to_string(), destination.to_string());
        (
            self.extension,
            parts,
            computed,
            self.addresses.map(text),
            self.cut_off,
        )
    }
}

/// A recipe in a pickle, without the size of the header, which the bytes tell.
/// The addresses are text, so that a pickle needs no names from `ipaddress`.
pub type SavedRecipe = (
    usize,
    Vec<usize>,
    Vec<String>,
    Option<(String, String)>,
    bool,
);

/// The recipe of a pickled packet. None if neither parsing nor building makes
/// a packet from these pieces. `computable` names the fields that take None,
/// and `covers_addresses` says whether there is a `with_checksum`.
pub fn load<B: Build>(
    packet: &'static str,
    data: &[u8],
    saved: SavedRecipe,
    computable: impl Iterator<Item = &'static str>,
    covers_addresses: bool,
) -> Option<Recipe> {
    let (extension, parts, names, addresses, cut_off) = saved;
    let header = B::measure_header(data).ok()?;
    let computed: Vec<_> = computable
        .chain(B::MARK)
        .filter(|field| names.iter().any(|name| name == field))
        .collect();
    if extension > data.len().checked_sub(header)?
        || computed.len() != names.len()
        || addresses.is_some() && !covers_addresses
    {
        return None;
    }
    let addresses = match addresses {
        Some((source, destination)) => Some((source.parse().ok()?, destination.parse().ok()?)),
        None => None,
    };
    let recipe = Recipe {
        header,
        extension,
        parts,
        computed,
        addresses,
        cut_off,
    };
    if let Some((source, destination)) = addresses {
        let mut draft = Draft::<B::Header>::split(packet, data, &recipe);
        let (source, destination) = (AddressInput(Some(source)), AddressInput(Some(destination)));
        draft.use_addresses(source, destination).ok()?;
        B::finish(&mut draft).ok()?;
    }
    let mut draft = Draft::split(packet, data, &recipe);
    if !B::has_possible_size(&draft, data) || !B::has_possible_parts(&draft) {
        return None;
    }
    // Computed fields must have the values that they would get now.
    if B::finish(&mut draft).ok()? != data {
        return None;
    }
    let announced = || B::extension_size(data);
    draft.check_header(B::PAYLOAD, announced).ok()?;
    Some(draft.recipe())
}

/// pnet's mutable view of the fixed part of a header.
pub trait Header: Sized {
    /// The fewest bytes that pnet accepts, which can be less than the header.
    fn minimum_size() -> usize;
    fn owned(bytes: Vec<u8>) -> Self;
    fn bytes(&self) -> &[u8];
}

/// A field that says where the content of another field ends.
pub enum Length {
    /// Counts the header too, like the length of IPv4.
    WithHeader(&'static str),
    /// Counts only the payload, like the length of IPv6.
    OfPayload(&'static str),
}

/// How much new content fits a length that stays as it is.
pub struct Room {
    pub field: &'static str,
    pub length: &'static str,
    /// Less would make a reader take what follows for the rest.
    pub least: usize,
    pub most: usize,
    /// What the numbers count.
    pub unit: &'static str,
}

impl Room {
    fn fits(&self, size: usize) -> bool {
        (self.least..=self.most).contains(&size)
    }

    /// Also says which fields to compute again.
    fn problem(&self, names: &[&str]) -> String {
        let Self {
            length,
            least,
            most,
            unit,
            ..
        } = self;
        let size = match least {
            0 => format!("at most {most}"),
            _ if least == most => format!("exactly {most}"),
            _ => format!("{least} to {most}"),
        };
        let end = if *most == 1 { "" } else { "s" };
        let them = if names.len() == 1 { "it" } else { "them" };
        let names = names.join("=None, ");
        format!(
            "must have {size} {unit}{end} to fit {length}: \
             pass {names}=None to compute {them} again"
        )
    }
}

/// What the `packet!` macro cannot derive from the fields.
pub trait Build {
    type Header: Header;

    /// The field that holds the bytes after the header.
    const PAYLOAD: &'static str = "payload";

    /// The field that says where the payload ends.
    const LENGTH: Option<Length> = None;

    /// The field that holds the variable part of the header, and the field that
    /// says where it ends.
    const HEADER_LENGTH: Option<(&'static str, &'static str)> = None;

    /// Building fills up the header to a multiple of this many bytes.
    const UNIT: usize = 1;

    /// Whether packets of this type stand in a list, so that the next one
    /// starts where the length says.
    const IN_LIST: bool = false;

    /// A note among the computed fields that is not a field.
    const MARK: Option<&'static str> = None;

    /// Size of the smallest header, which is the fixed part for most types.
    fn header_size() -> usize {
        Self::Header::minimum_size()
    }

    /// Size of the header at the start of `data`, or what is wrong with it.
    fn measure_header(_data: &[u8]) -> Result<usize, String> {
        Ok(Self::header_size())
    }

    /// Sets defaults other than zero and names the computed fields.
    fn defaults(_draft: &mut Draft<Self::Header>) {}

    /// Size of the variable part of the header, as the header announces it. A
    /// parsed packet may end before that.
    fn extension_size(_data: &[u8]) -> usize {
        0
    }

    /// Sizes of the parts of the variable part, for a type with several.
    fn parts(_data: &[u8]) -> Vec<usize> {
        Vec::new()
    }

    /// Size of the whole packet, if the packet itself states it. None if it
    /// does not, or if its length says "unknown".
    fn stated_size(_data: &[u8]) -> Option<usize> {
        None
    }

    /// Where the packet ends. Bytes may follow it, such as Ethernet padding. A
    /// size that cannot be right does not count: one that ends inside the
    /// header, or after the data because the packet was cut off.
    fn end(data: &[u8]) -> usize {
        Self::stated_size(data)
            .filter(|size| (Self::whole_header(data)..data.len()).contains(size))
            .unwrap_or(data.len())
    }

    /// Size of the header with its variable part, which may be cut off.
    fn whole_header(data: &[u8]) -> usize {
        Self::measure_header(data).unwrap_or(data.len()) + Self::extension_size(data)
    }

    /// The bytes between the header and the end of the packet.
    fn body(data: &[u8]) -> &[u8] {
        let end = Self::end(data);
        &data[Self::whole_header(data).min(end)..end]
    }

    /// Checks sizes, fills in the computed fields and returns the packet.
    fn finish(draft: &mut Draft<Self::Header>) -> PyResult<Vec<u8>> {
        Ok(draft.join())
    }

    /// How much of the variable part fits the length of the header in `data`.
    fn header_room(data: &[u8]) -> Option<Room> {
        let (field, length) = Self::HEADER_LENGTH?;
        let most = Self::extension_size(data);
        Some(Room {
            field,
            length,
            least: (most + 1).saturating_sub(Self::UNIT),
            most,
            unit: "byte",
        })
    }

    /// The lengths that the caller did not name and that new content does not
    /// fit.
    fn misfits(draft: &Draft<Self::Header>, original: &[u8], data: &[u8]) -> Vec<Room> {
        let mut misfits = Vec::new();
        if !draft.new_extension && !draft.new_payload {
            return misfits;
        }
        let header = Self::header_room(data).filter(|_| draft.new_extension);
        let new_variable = header.as_ref().map(|room| room.field);
        misfits.extend(
            header.filter(|room| draft.keeps(room.length) && !room.fits(draft.extension_len())),
        );
        let (Some(length), Some(stated)) = (Self::LENGTH, Self::stated_size(data)) else {
            return misfits;
        };
        let room = |field, length, most| Room {
            field,
            length,
            least: if Self::IN_LIST { most } else { 0 },
            most,
            unit: "byte",
        };
        match length {
            Length::OfPayload(length) => {
                let most = stated.saturating_sub(Self::whole_header(data));
                let room = room(Self::PAYLOAD, length, most);
                if draft.new_payload && draft.keeps(length) && !room.fits(draft.payload_len()) {
                    misfits.push(room);
                }
            }
            Length::WithHeader(length) => {
                // One that ends inside the header says nothing, unless it only
                // does so because the header grows.
                let header = if misfits.is_empty() {
                    Self::whole_header(data)
                } else {
                    draft.header_len()
                };
                let counts = stated >= Self::whole_header(original).min(header);
                let grows = new_variable.is_some() && draft.size() > original.len();
                if !counts || !draft.keeps(length) {
                    return misfits;
                }
                let (field, size) = match new_variable {
                    Some(field) if !draft.new_payload || draft.header_len() > stated => {
                        (field, draft.extension_len())
                    }
                    _ => (Self::PAYLOAD, draft.payload_len()),
                };
                let room = room(field, length, stated.saturating_sub(draft.size() - size));
                // With another header, a length that was right is wrong now.
                let follows = !misfits.is_empty() && original.len() == stated;
                if (draft.new_payload || grows) && !room.fits(size)
                    || follows && draft.size() != stated
                {
                    misfits.push(room);
                }
            }
        }
        misfits
    }

    /// Whether building accepts a variable part of this size together with a
    /// length that announces another size.
    fn accepts_extension(_size: usize) -> bool {
        false
    }

    /// Whether the variable part of a pickled packet can have its size.
    fn has_possible_size(draft: &Draft<Self::Header>, data: &[u8]) -> bool {
        let size = draft.extension_len();
        let announced = Self::extension_size(data);
        if size == announced {
            return !draft.cut_off;
        }
        // The header announced more when it was parsed. It can announce less
        // now, if its length was changed.
        let most = Self::extension_size(&vec![0xFF; Self::header_size()]);
        let was_cut_off = size < announced || size < most && Self::accepts_extension(most);
        Self::accepts_extension(size) || draft.cut_off && was_cut_off
    }

    /// Whether the other pieces of a pickled packet fit this type.
    fn has_possible_parts(draft: &Draft<Self::Header>) -> bool {
        draft.parts.is_empty()
    }
}

/// A packet in pieces. Dereferences to pnet's view of the fixed header.
pub struct Draft<H> {
    packet: &'static str,
    header: H,
    /// The variable part of the header, such as options.
    extension: Vec<u8>,
    /// Sizes of the parts of `extension`, for a type with several.
    pub parts: Vec<usize>,
    payload: Vec<u8>,
    computed: Vec<&'static str>,
    /// The computed fields that the caller asked for by passing None.
    requested: Vec<&'static str>,
    /// The fields that the caller gave a value for.
    passed: Vec<&'static str>,
    /// Why a value cannot be written.
    problem: Option<PyErr>,
    /// The lengths that new content does not fit, if they stay as they are.
    misfits: Vec<Room>,
    /// Whether the caller changed the variable part of the header.
    new_extension: bool,
    /// Whether the caller changed the payload.
    new_payload: bool,
    addresses: Option<(IpAddr, IpAddr)>,
    /// Whether the size limit applies. Parsed packets may already exceed it
    /// and stay editable, until an argument sets their size.
    check_size: bool,
    /// Whether the packet was parsed and ended before the end of its header.
    pub cut_off: bool,
}

impl<H> Deref for Draft<H> {
    type Target = H;

    fn deref(&self) -> &H {
        &self.header
    }
}

impl<H> DerefMut for Draft<H> {
    fn deref_mut(&mut self) -> &mut H {
        &mut self.header
    }
}

impl<H: Header> Draft<H> {
    pub fn new(packet: &'static str, header_size: usize) -> Self {
        Self::split(
            packet,
            &vec![0; header_size],
            &Recipe::parsed(header_size, 0, Vec::new()),
        )
    }

    pub fn split(packet: &'static str, data: &[u8], recipe: &Recipe) -> Self {
        let (header, rest) = data.split_at(recipe.header);
        let cut_off = recipe.cut_off || recipe.extension > rest.len();
        let (extension, payload) = rest.split_at(recipe.extension.min(rest.len()));
        Self {
            packet,
            header: H::owned(header.to_vec()),
            extension: extension.to_vec(),
            parts: recipe.parts.clone(),
            payload: payload.to_vec(),
            computed: recipe.computed.clone(),
            requested: Vec::new(),
            passed: Vec::new(),
            problem: None,
            misfits: Vec::new(),
            new_extension: false,
            new_payload: false,
            addresses: recipe.addresses,
            check_size: false,
            cut_off,
        }
    }

    pub fn recipe(self) -> Recipe {
        Recipe {
            header: self.header.bytes().len(),
            extension: self.extension.len(),
            parts: self.parts,
            computed: self.computed,
            addresses: self.addresses,
            cut_off: self.cut_off,
        }
    }

    /// Fails if a new payload follows a header that is still cut off, because
    /// it would be read as the rest of the header. `announced` is the size of
    /// the variable part that the finished header announces.
    pub fn check_header(
        &mut self,
        payload: &str,
        announced: impl FnOnce() -> usize,
    ) -> PyResult<()> {
        self.cut_off = self.cut_off && announced() != self.extension.len();
        if self.cut_off && !self.payload.is_empty() {
            return Err(self.error(payload, "cannot change, because the header is cut off"));
        }
        Ok(())
    }

    /// Fails if new content does not fit a length that stays as it is, because
    /// a reader would lose a part of the packet or take it for something else.
    /// `checksum` says whether the packet has one, and whether it covers the IP
    /// addresses.
    pub fn check_lengths<B: Build<Header = H>>(
        &mut self,
        original: &[u8],
        data: &[u8],
        checksum: Option<bool>,
    ) -> PyResult<()> {
        let noted = std::mem::take(&mut self.misfits);
        let mut misfits = B::misfits(self, original, data);
        misfits.extend(noted.into_iter().filter(|room| self.keeps(room.length)));
        let Some(first) = misfits.first() else {
            return Ok(());
        };
        let mut names: Vec<_> = misfits.iter().map(|room| room.length).collect();
        let mut and_then = "";
        match checksum.filter(|_| self.keeps("checksum")) {
            Some(true) if self.addresses.is_none() => and_then = ", and then call with_checksum",
            Some(_) => names.push("checksum"),
            None => {}
        }
        let problem = first.problem(&names) + and_then;
        Err(self.error(first.field, &problem))
    }

    /// Notes that new content does not fit a length, for `check_lengths`.
    pub fn limit(&mut self, size: usize, room: Room) {
        if !room.fits(size) {
            self.misfits.push(room);
        }
    }

    /// Fills up a new variable part like one whose length is computed, if it
    /// fits the length that stays as it is.
    pub fn fill<B: Build<Header = H>>(&mut self) {
        if B::UNIT == 1 || !self.new_extension {
            return;
        }
        if let Some(room) = B::header_room(self.header.bytes()) {
            if self.keeps(room.length) && room.fits(self.extension_len()) {
                self.extension.resize(room.most, 0);
            }
        }
    }

    /// Whether the caller neither named the field nor leaves it to be computed.
    fn keeps(&self, field: &str) -> bool {
        !self.computes(field) && !self.passed(field)
    }

    /// Writes one argument, or notes that its field is to be computed.
    pub fn apply<I: Input>(
        &mut self,
        field: &'static str,
        argument: Argument<I>,
        write: impl FnOnce(&mut Self, I::Value),
    ) -> PyResult<()> {
        let Argument::Given(input) = argument else {
            return Ok(());
        };
        let value = input
            .check()
            .map_err(|problem| self.error(field, &problem))?;
        match value {
            Some(value) => {
                self.computed.retain(|name| *name != field);
                self.passed.push(field);
                write(self, value);
            }
            None => {
                self.compute(field);
                self.requested.push(field);
            }
        }
        self.accepted()
    }

    pub fn passed(&self, field: &str) -> bool {
        self.passed.contains(&field)
    }

    pub fn requested(&self, field: &str) -> bool {
        self.requested.contains(&field)
    }

    /// Notes that a value cannot be written.
    pub fn refuse(&mut self, field: &str, problem: &str) {
        self.problem = Some(self.error(field, problem));
    }

    /// Fails if a value was refused.
    pub fn accepted(&mut self) -> PyResult<()> {
        self.problem.take().map_or(Ok(()), Err)
    }

    pub fn compute(&mut self, field: &'static str) {
        if !self.computes(field) {
            self.computed.push(field);
        }
    }

    pub fn computes(&self, field: &str) -> bool {
        self.computed.contains(&field)
    }

    /// Asks for a checksum that covers these addresses.
    pub fn use_addresses(
        &mut self,
        source: AddressInput<IpAddr>,
        destination: AddressInput<IpAddr>,
    ) -> PyResult<()> {
        let kind = <IpAddr as Address>::KIND;
        let invalid = |name| packet_error(format!("the {name} of the checksum must be {kind}"));
        let source = source.0.ok_or_else(|| invalid("source"))?;
        let destination = destination.0.ok_or_else(|| invalid("destination"))?;
        if source.is_ipv4() != destination.is_ipv4() {
            return Err(packet_error(
                "the source and destination of the checksum must have the same IP version".into(),
            ));
        }
        self.addresses = Some((source, destination));
        self.compute("checksum");
        // No IP packet can carry a larger one, so its checksum means nothing.
        self.check_size = true;
        Ok(())
    }

    /// The addresses that `with_checksum` was given, if any. Fails when the
    /// caller asked for a checksum that needs them.
    pub fn addresses(&self) -> PyResult<Option<(IpAddr, IpAddr)>> {
        if self.addresses.is_none() && self.requested("checksum") {
            let problem = "covers the IP addresses: call with_checksum to compute it";
            return Err(self.error("checksum", problem));
        }
        Ok(self.addresses)
    }

    /// The checksum for the addresses that `with_checksum` was given, if any.
    pub fn checksum_over_addresses(
        &self,
        ipv4: impl FnOnce(&Ipv4Addr, &Ipv4Addr) -> u16,
        ipv6: impl FnOnce(&Ipv6Addr, &Ipv6Addr) -> u16,
    ) -> PyResult<Option<u16>> {
        Ok(match self.addresses()? {
            Some((IpAddr::V4(source), IpAddr::V4(destination))) => {
                Some(ipv4(&source, &destination))
            }
            Some((IpAddr::V6(source), IpAddr::V6(destination))) => {
                Some(ipv6(&source, &destination))
            }
            _ => None,
        })
    }

    pub fn put_extension(&mut self, bytes: Vec<u8>) {
        self.new_extension = bytes != self.extension;
        self.extension = bytes;
        self.check_size = true;
    }

    /// Adds zeros until the header is a multiple of `unit` bytes long.
    pub fn pad_extension(&mut self, unit: usize) {
        let fixed = self.header.bytes().len();
        let size = self.header_len().next_multiple_of(unit) - fixed;
        self.extension.resize(size, 0);
    }

    /// Options that were cut off count as the same without their filler.
    pub fn put_options(&mut self, list: List) {
        let same = list.bytes[..list.given] == self.extension;
        self.put_extension(list.bytes);
        self.new_extension &= !same;
    }

    pub fn put_payload(&mut self, bytes: Vec<u8>) {
        self.new_payload = bytes != self.payload;
        self.payload = bytes;
        self.check_size = true;
    }

    pub fn extension(&self) -> &[u8] {
        &self.extension
    }

    pub fn extension_len(&self) -> usize {
        self.extension.len()
    }

    pub fn payload_len(&self) -> usize {
        self.payload.len()
    }

    pub fn header_len(&self) -> usize {
        self.header.bytes().len() + self.extension.len()
    }

    /// The header length in units of 4 bytes, for its field.
    pub fn header_words(&self, field: &str) -> PyResult<u8> {
        if self.header_len() % WORD != 0 {
            return Err(self.error(field, "cannot be computed, because the options are cut off"));
        }
        Ok((self.header_len() / WORD) as u8)
    }

    pub fn size(&self) -> usize {
        self.header_len() + self.payload.len()
    }

    /// Fails when the packet is larger than `limit`.
    pub fn check_size(&self, field: &str, limit: usize) -> PyResult<()> {
        if self.check_size && self.size() > limit {
            let problem = format!(
                "is too large: {} would have {} bytes, the limit is {limit}",
                self.packet,
                self.size(),
            );
            return Err(self.error(field, &problem));
        }
        Ok(())
    }

    /// Converts a computed size to the 16 bits of its field.
    pub fn fit(&self, field: &str, size: usize) -> PyResult<u16> {
        u16::try_from(size).map_err(|_| self.error(field, "cannot hold the size of the packet"))
    }

    pub fn error(&self, field: &str, problem: &str) -> PyErr {
        packet_error(format!("{}.{field} {problem}", self.packet))
    }

    pub fn join(&self) -> Vec<u8> {
        [self.header.bytes(), &self.extension, &self.payload].concat()
    }
}

/// An optional argument. Unlike `Option`, it does not accept None.
pub enum Argument<T> {
    Omitted,
    Given(T),
}

pub fn omitted<T>() -> Argument<T> {
    Argument::Omitted
}

impl<'a, 'py, T: FromPyObject<'a, 'py>> FromPyObject<'a, 'py> for Argument<T> {
    type Error = T::Error;

    const INPUT_TYPE: PyStaticExpr = T::INPUT_TYPE;

    fn extract(object: Borrowed<'a, 'py, PyAny>) -> Result<Self, T::Error> {
        T::extract(object).map(Self::Given)
    }
}

/// An argument of the right type, whose value may still not fit its field.
pub trait Input {
    type Value;

    /// Whether the argument can be None to compute the field.
    const COMPUTABLE: bool = false;

    /// The value, None if the field is to be computed, or what is wrong.
    fn check(self) -> Result<Option<Self::Value>, String>;
}

/// `None` asks for a computed value.
impl<T: Input> Input for Option<T> {
    type Value = T::Value;

    const COMPUTABLE: bool = true;

    fn check(self) -> Result<Option<T::Value>, String> {
        self.map_or(Ok(None), T::check)
    }
}

/// A field that a packet may not have. `None` removes it.
pub struct Maybe<T>(Option<T>);

impl<'a, 'py, T: FromPyObject<'a, 'py>> FromPyObject<'a, 'py> for Maybe<T> {
    type Error = T::Error;

    const INPUT_TYPE: PyStaticExpr = <Option<T> as FromPyObject<'a, 'py>>::INPUT_TYPE;

    fn extract(object: Borrowed<'a, 'py, PyAny>) -> Result<Self, T::Error> {
        Option::extract(object).map(Self)
    }
}

impl<T: Input> Input for Maybe<T> {
    type Value = Option<T::Value>;

    fn check(self) -> Result<Option<Option<T::Value>>, String> {
        self.0
            .map_or(Ok(Some(None)), |input| input.check().map(Some))
    }
}

impl Input for bool {
    type Value = bool;

    fn check(self) -> Result<Option<bool>, String> {
        Ok(Some(self))
    }
}

/// An unsigned number of `BITS` bits.
pub struct UInt<T, const BITS: u32> {
    /// None if it does not even fit 64 bits.
    number: Option<u64>,
    holder: PhantomData<T>,
}

impl<'py, T, const BITS: u32> FromPyObject<'_, 'py> for UInt<T, BITS> {
    type Error = PyErr;

    const INPUT_TYPE: PyStaticExpr = <u64 as FromPyObject<'_, '_>>::INPUT_TYPE;

    fn extract(object: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        let number = match object.extract::<u64>() {
            Ok(number) => Some(number),
            Err(error) if error.is_instance_of::<PyOverflowError>(object.py()) => None,
            Err(error) => return Err(error),
        };
        Ok(Self {
            number,
            holder: PhantomData,
        })
    }
}

impl<T: TryFrom<u64>, const BITS: u32> Input for UInt<T, BITS> {
    type Value = T;

    fn check(self) -> Result<Option<T>, String> {
        let limit = u64::MAX >> (u64::BITS - BITS);
        self.number
            .filter(|number| *number <= limit)
            .and_then(|number| T::try_from(number).ok())
            .map(Some)
            .ok_or_else(|| format!("must be between 0 and {limit}"))
    }
}

/// An address type that arguments accept as an object or as text.
pub trait Address: Sized {
    const KIND: &str;
    const TYPE: PyStaticExpr;

    fn from_text(text: &str) -> Option<Self>;
    fn from_object(object: Borrowed<'_, '_, PyAny>) -> Option<Self>;
}

impl Address for MACAddress {
    const KIND: &str = "a MAC address like 02:00:00:00:00:01";
    const TYPE: PyStaticExpr = MACAddress::TYPE_HINT;

    fn from_text(text: &str) -> Option<Self> {
        Self::parse(text)
    }

    fn from_object(object: Borrowed<'_, '_, PyAny>) -> Option<Self> {
        object.cast::<Self>().ok().map(|address| *address.get())
    }
}

impl Address for Ipv4Addr {
    const KIND: &str = "an IPv4 address";
    const TYPE: PyStaticExpr = <Self as IntoPyObject<'static>>::OUTPUT_TYPE;

    fn from_text(text: &str) -> Option<Self> {
        text.parse().ok()
    }

    fn from_object(object: Borrowed<'_, '_, PyAny>) -> Option<Self> {
        packed::<[u8; 4]>(object).map(Self::from)
    }
}

impl Address for Ipv6Addr {
    const KIND: &str = "an IPv6 address";
    const TYPE: PyStaticExpr = <Self as IntoPyObject<'static>>::OUTPUT_TYPE;

    fn from_text(text: &str) -> Option<Self> {
        text.parse().ok()
    }

    fn from_object(object: Borrowed<'_, '_, PyAny>) -> Option<Self> {
        packed::<[u8; 16]>(object).map(Self::from)
    }
}

impl Address for IpAddr {
    const KIND: &str = "an IP address";
    const TYPE: PyStaticExpr = <Self as IntoPyObject<'static>>::OUTPUT_TYPE;

    fn from_text(text: &str) -> Option<Self> {
        text.parse().ok()
    }

    fn from_object(object: Borrowed<'_, '_, PyAny>) -> Option<Self> {
        packed::<[u8; 4]>(object)
            .map(Self::from)
            .or_else(|| packed::<[u8; 16]>(object).map(Self::from))
    }
}

/// The bytes of an address object from the `ipaddress` module.
fn packed<T: for<'py> FromPyObjectOwned<'py>>(object: Borrowed<'_, '_, PyAny>) -> Option<T> {
    object.getattr("packed").ok()?.extract().ok()
}

/// An address argument. Holds None if the text is not an address.
pub struct AddressInput<T>(Option<T>);

impl<'py, T: Address> FromPyObject<'_, 'py> for AddressInput<T> {
    type Error = PyErr;

    const INPUT_TYPE: PyStaticExpr = type_hint_union!(&T::TYPE, &PyString::TYPE_HINT);

    fn extract(object: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        if let Ok(text) = object.cast::<PyString>() {
            return Ok(Self(T::from_text(&text.to_cow()?)));
        }
        match T::from_object(object) {
            Some(address) => Ok(Self(Some(address))),
            None => Err(PyTypeError::new_err(format!(
                "expected {} or its text, got {}",
                T::KIND,
                object.get_type().name()?,
            ))),
        }
    }
}

impl<T: Address> Input for AddressInput<T> {
    type Value = T;

    fn check(self) -> Result<Option<T>, String> {
        self.0
            .map(Some)
            .ok_or_else(|| format!("must be {}", T::KIND))
    }
}

/// Payload bytes: a byte buffer, a packet, or another object with `__bytes__`.
pub struct PayloadInput(Vec<u8>);

impl<'py> FromPyObject<'_, 'py> for PayloadInput {
    type Error = PyErr;

    const INPUT_TYPE: PyStaticExpr = type_hint_union!(
        &<ByteInput as FromPyObject<'_, '_>>::INPUT_TYPE,
        &type_hint_identifier!("typing", "SupportsBytes")
    );

    fn extract(object: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        let error = match ByteInput::extract(object) {
            Ok(bytes) => return Ok(Self(bytes.0.into_vec())),
            Err(error) => error,
        };
        if !object.hasattr("__bytes__")? {
            return Err(error);
        }
        let bytes = object.call_method0("__bytes__")?;
        Ok(Self(bytes.cast::<PyBytes>()?.as_bytes().to_vec()))
    }
}

impl Input for PayloadInput {
    type Value = Vec<u8>;

    fn check(self) -> Result<Option<Vec<u8>>, String> {
        Ok(Some(self.0))
    }
}

/// Bytes for a field of `SIZE` bytes. Fewer are filled up with zeros.
pub struct FixedInput<const SIZE: usize>(PayloadInput);

pub struct Fixed<const SIZE: usize> {
    pub bytes: [u8; SIZE],
    /// How many of the bytes the caller passed.
    pub given: usize,
}

impl<'py, const SIZE: usize> FromPyObject<'_, 'py> for FixedInput<SIZE> {
    type Error = PyErr;

    const INPUT_TYPE: PyStaticExpr = PayloadInput::INPUT_TYPE;

    fn extract(object: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        PayloadInput::extract(object).map(Self)
    }
}

impl<const SIZE: usize> Input for FixedInput<SIZE> {
    type Value = Fixed<SIZE>;

    fn check(self) -> Result<Option<Fixed<SIZE>>, String> {
        let PayloadInput(given) = self.0;
        let mut bytes = [0; SIZE];
        bytes
            .get_mut(..given.len())
            .ok_or_else(|| format!("has {} bytes, the limit is {SIZE}", given.len()))?
            .copy_from_slice(&given);
        Ok(Some(Fixed {
            bytes,
            given: given.len(),
        }))
    }
}

/// A packet type that stands in a list inside another one, such as an option.
pub trait Item {
    /// The list is a multiple of this many bytes long.
    const UNIT: usize = 1;
    /// The most bytes that one list can take.
    const LIMIT: usize = usize::MAX;

    fn data(&self) -> &[u8];
}

/// IPv4 and TCP count a header of 20 bytes and its options in 4 bits, in units
/// of 4 bytes.
pub const WORD: usize = 4;
pub const WORDS_LIMIT: usize = 15 * WORD - 20;

/// A list of items, joined and padded.
pub struct ItemsInput<T> {
    list: List,
    item: PhantomData<T>,
}

pub struct List {
    pub bytes: Vec<u8>,
    pub count: usize,
    /// How many of the bytes the items have. The others fill up the list.
    given: usize,
}

impl<'py, T: Item + PyClass<Frozen = True> + Sync> FromPyObject<'_, 'py> for ItemsInput<T> {
    type Error = PyErr;

    const INPUT_TYPE: PyStaticExpr = type_hint_subscript!(
        type_hint_identifier!("collections.abc", "Sequence"),
        T::TYPE_HINT
    );

    fn extract(object: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        let mut bytes = Vec::new();
        let expected = format!("a sequence of {}", T::NAME);
        // PyO3's own error for text names a Rust type.
        if object.is_instance_of::<PyString>() {
            return Err(wrong_type(&expected, object));
        }
        let items = object
            .extract::<Vec<Bound<'py, PyAny>>>()
            .map_err(|error| explain(object.py(), error, || wrong_type(&expected, object)))?;
        for item in &items {
            let Ok(item) = item.cast::<T>() else {
                let name = item.get_type().name()?;
                let message = format!("expected {expected}, but an item is of type {name}");
                return Err(PyTypeError::new_err(message));
            };
            bytes.extend_from_slice(item.get().data());
        }
        let given = bytes.len();
        bytes.resize(given.next_multiple_of(T::UNIT), 0);
        let count = items.len();
        Ok(Self {
            list: List {
                bytes,
                count,
                given,
            },
            item: PhantomData,
        })
    }
}

impl<T: Item> Input for ItemsInput<T> {
    type Value = List;

    fn check(self) -> Result<Option<List>, String> {
        let size = self.list.bytes.len();
        if size > T::LIMIT {
            return Err(format!("take {size} bytes, the limit is {}", T::LIMIT));
        }
        Ok(Some(self.list))
    }
}

/// Size of an IPv4 or TCP option, whose length is in its second byte. A 1-byte
/// option has none.
pub fn option_size(header: usize, option: &[u8]) -> Option<usize> {
    match header {
        1 => Some(1),
        _ => option.get(1).copied().map(usize::from),
    }
}

/// Finishes an IPv4 or TCP option. Both have the same layout: a number, then
/// a length and data unless the number stands for a 1-byte option.
pub fn finish_option<H: Header>(draft: &mut Draft<H>, one_byte: bool) -> PyResult<Vec<u8>> {
    draft.check_size("data", u8::MAX.into())?;
    if one_byte {
        if draft.computes("length") {
            draft.put_extension(Vec::new());
        }
        for (field, size) in [
            ("length", draft.extension_len()),
            ("data", draft.payload_len()),
        ] {
            if size > 0 {
                return Err(draft.error(field, "does not exist in a 1-byte option"));
            }
        }
    } else if draft.computes("length") {
        let size = 2 + draft.payload_len();
        let length = u8::try_from(size).map_err(|_| draft.error("data", "is too large"))?;
        draft.put_extension(vec![length]);
    }
    Ok(draft.join())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check<T: TryFrom<u64>, const BITS: u32>(number: Option<u64>) -> Result<Option<T>, String> {
        let holder = PhantomData;
        UInt::<T, BITS> { number, holder }.check()
    }

    #[test]
    fn numbers_must_fit_the_bits_of_their_field() {
        assert_eq!(check::<u8, 1>(Some(1)), Ok(Some(1)));
        assert_eq!(
            check::<u8, 1>(Some(2)),
            Err("must be between 0 and 1".into())
        );
        assert_eq!(check::<u64, 64>(Some(u64::MAX)), Ok(Some(u64::MAX)));
        assert_eq!(
            check::<u64, 64>(None),
            Err("must be between 0 and 18446744073709551615".into())
        );
    }
}
