/// The order in which the computer that wrote a file stored its numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByteOrder {
    Little,
    Big,
}

impl ByteOrder {
    /// The number at position `at`, which must be inside of `bytes`.
    pub fn u16(self, bytes: &[u8], at: usize) -> u16 {
        let number = [bytes[at], bytes[at + 1]];
        match self {
            Self::Little => u16::from_le_bytes(number),
            Self::Big => u16::from_be_bytes(number),
        }
    }

    /// The number at position `at`, which must be inside of `bytes`.
    pub fn u32(self, bytes: &[u8], at: usize) -> u32 {
        let number = [bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]];
        match self {
            Self::Little => u32::from_le_bytes(number),
            Self::Big => u32::from_be_bytes(number),
        }
    }
    /// The number at position `at`, which must be inside of `bytes`.
    pub fn u64(self, bytes: &[u8], at: usize) -> u64 {
        let [first, second] = [at, at + 4].map(|at| u64::from(self.u32(bytes, at)));
        match self {
            Self::Little => second << 32 | first,
            Self::Big => first << 32 | second,
        }
    }
}
