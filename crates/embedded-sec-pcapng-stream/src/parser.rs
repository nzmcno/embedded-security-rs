//! Block framing, section state and the two reader front ends:
//! [`StreamParser`] (incremental, caller-managed buffer) and
//! [`SliceReader`] (lazy iterator over a complete slice).

use core::fmt;

use crate::blocks::{
    parse_dsb, parse_epb, parse_idb, parse_isb, parse_nrb, parse_shb, parse_spb, Block, UnknownBlock,
    BLOCK_TYPE_DSB, BLOCK_TYPE_EPB, BLOCK_TYPE_IDB, BLOCK_TYPE_ISB, BLOCK_TYPE_NRB, BLOCK_TYPE_SHB,
    BLOCK_TYPE_SPB, MIN_BLOCK_LEN,
};
use crate::endian::Endianness;
use crate::time::InterfaceInfo;
use crate::Error;

/// Octets of the SHB block type as stored (palindromic, endian-neutral).
const SHB_TYPE_OCTETS: [u8; 4] = [0x0A, 0x0D, 0x0D, 0x0A];
/// Block type + Block Total Length.
const HEADER_LEN: usize = 8;
/// Block type + Block Total Length + byte-order magic.
const SHB_PROBE_LEN: usize = 12;

/// Resource limits applied while parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Limits {
    /// Largest accepted Block Total Length in octets. Larger blocks yield
    /// [`Error::BlockTooLarge`]. Must be at least 28 for SHBs to parse.
    pub max_block_len: u32,
    /// Largest number of options (excluding `opt_endofopt`) per block.
    pub max_options: u16,
    /// Largest number of records (excluding `nrb_record_end`) per NRB.
    pub max_name_records: u16,
}

impl Limits {
    /// Defaults: 256 KiB blocks, 64 options, 256 name records.
    pub const DEFAULT: Self = Self { max_block_len: 262_144, max_options: 64, max_name_records: 256 };

    /// Returns a copy with `max_block_len` replaced.
    #[must_use]
    pub const fn with_max_block_len(mut self, v: u32) -> Self {
        self.max_block_len = v;
        self
    }

    /// Returns a copy with `max_options` replaced.
    #[must_use]
    pub const fn with_max_options(mut self, v: u16) -> Self {
        self.max_options = v;
        self
    }

    /// Returns a copy with `max_name_records` replaced.
    #[must_use]
    pub const fn with_max_name_records(mut self, v: u16) -> Self {
        self.max_name_records = v;
        self
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Outcome of one [`StreamParser::parse_next`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parsed<'b> {
    /// A complete, validated block was found at the start of the buffer.
    Block {
        /// The block, borrowing from the caller's buffer.
        block: Block<'b>,
        /// Octets to discard from the front of the buffer before the next call.
        consumed: usize,
    },
    /// The buffer must hold at least this many octets in total (counted
    /// from its start) before parsing can make progress. Nothing was
    /// consumed and the parser state is unchanged.
    NeedMore(usize),
}

/// Incremental pcapng parser with a fixed-capacity interface table.
///
/// The caller owns the buffer: it appends received octets, calls
/// [`parse_next`](Self::parse_next), and on [`Parsed::Block`] drops
/// `consumed` octets from the front. The parser never copies input.
///
/// `MAX_IF` bounds the number of Interface Description Blocks per section
/// (RAM estimate: `MAX_IF * size_of::<InterfaceInfo>()`, about 16 octets
/// each on 32-bit targets, plus ~16 octets of state; not measured).
///
/// On error the parser state is unchanged; the same buffer yields the same
/// error. Recovery (e.g. skipping to the next SHB) is not supported.
#[derive(Debug, Clone)]
pub struct StreamParser<const MAX_IF: usize> {
    limits: Limits,
    endian: Option<Endianness>,
    if_count: usize,
    interfaces: [InterfaceInfo; MAX_IF],
}

impl<const MAX_IF: usize> Default for StreamParser<MAX_IF> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_IF: usize> StreamParser<MAX_IF> {
    /// Creates a parser with [`Limits::DEFAULT`].
    #[must_use]
    pub const fn new() -> Self {
        Self::with_limits(Limits::DEFAULT)
    }

    /// Creates a parser with explicit limits.
    #[must_use]
    pub const fn with_limits(limits: Limits) -> Self {
        Self { limits, endian: None, if_count: 0, interfaces: [InterfaceInfo::EMPTY; MAX_IF] }
    }

    /// Limits in use.
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Byte order of the current section, `None` before the first SHB.
    #[must_use]
    pub const fn endianness(&self) -> Option<Endianness> {
        self.endian
    }

    /// Number of interfaces defined in the current section.
    #[must_use]
    pub const fn interface_count(&self) -> usize {
        self.if_count
    }

    /// Metadata of interface `id` in the current section.
    #[must_use]
    pub fn interface(&self, id: u32) -> Option<InterfaceInfo> {
        let idx = usize::try_from(id).ok()?;
        self.active_interfaces().get(idx).copied()
    }

    fn active_interfaces(&self) -> &[InterfaceInfo] {
        self.interfaces.get(..self.if_count).unwrap_or(&[])
    }

    /// Attempts to parse one block at the start of `buf`.
    ///
    /// Validation order: header available (else `NeedMore(8)`, or
    /// `NeedMore(12)` for an SHB), SHB required first, byte-order magic,
    /// length >= 12, multiple of 4, <= `max_block_len`, whole block
    /// available (else `NeedMore(total)`), trailing length, then the typed
    /// body checks.
    pub fn parse_next<'b>(&mut self, buf: &'b [u8]) -> Result<Parsed<'b>, Error> {
        let Some(head) = buf.first_chunk::<HEADER_LEN>() else {
            return Ok(Parsed::NeedMore(HEADER_LEN));
        };
        let type_octets = [head[0], head[1], head[2], head[3]];
        let len_octets = [head[4], head[5], head[6], head[7]];

        let (endian, block_type) = if type_octets == SHB_TYPE_OCTETS {
            let Some(probe) = buf.first_chunk::<SHB_PROBE_LEN>() else {
                return Ok(Parsed::NeedMore(SHB_PROBE_LEN));
            };
            let magic = [probe[8], probe[9], probe[10], probe[11]];
            let e = Endianness::from_magic(magic).ok_or(Error::BadByteOrderMagic)?;
            (e, BLOCK_TYPE_SHB)
        } else {
            let e = self.endian.ok_or(Error::MissingSectionHeader)?;
            (e, e.u32(type_octets))
        };

        let total_len = endian.u32(len_octets);
        if total_len < MIN_BLOCK_LEN {
            return Err(Error::BlockTooShort { block_type, total_len });
        }
        if total_len % 4 != 0 {
            return Err(Error::UnalignedBlockLength(total_len));
        }
        if total_len > self.limits.max_block_len {
            return Err(Error::BlockTooLarge(total_len));
        }
        let total = usize::try_from(total_len).map_err(|_| Error::BlockTooLarge(total_len))?;
        let Some(block_octets) = buf.get(..total) else {
            return Ok(Parsed::NeedMore(total));
        };
        let short = Error::BlockTooShort { block_type, total_len };
        let (front, trailer) = block_octets.split_last_chunk::<4>().ok_or(short)?;
        let trailing = endian.u32(*trailer);
        if trailing != total_len {
            return Err(Error::TrailingLengthMismatch { leading: total_len, trailing });
        }
        let body = front.get(HEADER_LEN..).ok_or(short)?;

        let block = self.parse_body(block_type, total_len, endian, body)?;
        Ok(Parsed::Block { block, consumed: total })
    }

    /// Parses a framed body and commits section/interface state on success.
    fn parse_body<'b>(
        &mut self,
        block_type: u32,
        total_len: u32,
        endian: Endianness,
        body: &'b [u8],
    ) -> Result<Block<'b>, Error> {
        let limits = self.limits;
        match block_type {
            BLOCK_TYPE_SHB => {
                let shb = parse_shb(body, endian, total_len, &limits)?;
                // Commit: a new section resets the interface table.
                self.endian = Some(endian);
                self.if_count = 0;
                Ok(Block::SectionHeader(shb))
            }
            BLOCK_TYPE_IDB => {
                let id = u32::try_from(self.if_count).map_err(|_| Error::InterfaceTableFull)?;
                let idb = parse_idb(body, endian, total_len, id, &limits)?;
                let slot = self.interfaces.get_mut(self.if_count).ok_or(Error::InterfaceTableFull)?;
                // Commit.
                *slot = idb.info;
                self.if_count = self.if_count.saturating_add(1);
                Ok(Block::InterfaceDescription(idb))
            }
            BLOCK_TYPE_EPB => {
                parse_epb(body, endian, total_len, self.active_interfaces(), &limits).map(Block::EnhancedPacket)
            }
            BLOCK_TYPE_SPB => parse_spb(body, endian, total_len, self.active_interfaces()).map(Block::SimplePacket),
            BLOCK_TYPE_NRB => parse_nrb(body, endian, &limits).map(Block::NameResolution),
            BLOCK_TYPE_ISB => {
                parse_isb(body, endian, total_len, self.active_interfaces(), &limits).map(Block::InterfaceStatistics)
            }
            BLOCK_TYPE_DSB => parse_dsb(body, endian, total_len, &limits).map(Block::DecryptionSecrets),
            other => Ok(Block::Unknown(UnknownBlock { block_type: other, total_len, body })),
        }
    }
}

/// Lazy iterator over the blocks of a complete pcapng byte slice.
///
/// Yields `Ok(block)` for each block and stops after the first error
/// (fused). A slice ending inside a block yields [`Error::Truncated`].
/// `Debug` prints positions and lengths only, never input octets.
#[derive(Clone)]
pub struct SliceReader<'a, const MAX_IF: usize> {
    parser: StreamParser<MAX_IF>,
    rest: &'a [u8],
    position: usize,
    done: bool,
}

impl<const MAX_IF: usize> fmt::Debug for SliceReader<'_, MAX_IF> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SliceReader")
            .field("parser", &self.parser)
            .field("position", &self.position)
            .field("remaining_octets", &self.rest.len())
            .field("done", &self.done)
            .finish()
    }
}

impl<'a, const MAX_IF: usize> SliceReader<'a, MAX_IF> {
    /// Creates a reader with [`Limits::DEFAULT`].
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self::with_limits(input, Limits::DEFAULT)
    }

    /// Creates a reader with explicit limits.
    #[must_use]
    pub const fn with_limits(input: &'a [u8], limits: Limits) -> Self {
        Self { parser: StreamParser::with_limits(limits), rest: input, position: 0, done: false }
    }

    /// Octet offset of the next unread block within the input (on error:
    /// offset of the offending block).
    #[must_use]
    pub const fn position(&self) -> usize {
        self.position
    }

    /// Unread input.
    #[must_use]
    pub const fn remaining(&self) -> &'a [u8] {
        self.rest
    }

    /// The underlying parser (section byte order, interface table).
    #[must_use]
    pub const fn parser(&self) -> &StreamParser<MAX_IF> {
        &self.parser
    }
}

impl<'a, const MAX_IF: usize> Iterator for SliceReader<'a, MAX_IF> {
    type Item = Result<Block<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.rest.is_empty() {
            return None;
        }
        let input = self.rest;
        match self.parser.parse_next(input) {
            Ok(Parsed::Block { block, consumed }) => {
                self.rest = input.get(consumed..).unwrap_or(&[]);
                self.position = self.position.saturating_add(consumed);
                Some(Ok(block))
            }
            Ok(Parsed::NeedMore(_)) => {
                self.done = true;
                Some(Err(Error::Truncated))
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

impl<const MAX_IF: usize> core::iter::FusedIterator for SliceReader<'_, MAX_IF> {}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-derived LE SHB (draft 4.1): type, len 28, magic, 1.0, -1, len.
    const SHB_LE: [u8; 28] = [
        0x0A, 0x0D, 0x0D, 0x0A, 0x1C, 0x00, 0x00, 0x00, 0x4D, 0x3C, 0x2B, 0x1A, 0x01, 0x00, 0x00, 0x00, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x1C, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn need_more_progression_for_shb() {
        let mut p = StreamParser::<2>::new();
        assert_eq!(p.parse_next(&[]), Ok(Parsed::NeedMore(8)));
        assert_eq!(p.parse_next(&SHB_LE[..7]), Ok(Parsed::NeedMore(8)));
        assert_eq!(p.parse_next(&SHB_LE[..8]), Ok(Parsed::NeedMore(12)));
        assert_eq!(p.parse_next(&SHB_LE[..11]), Ok(Parsed::NeedMore(12)));
        assert_eq!(p.parse_next(&SHB_LE[..12]), Ok(Parsed::NeedMore(28)));
        assert_eq!(p.parse_next(&SHB_LE[..27]), Ok(Parsed::NeedMore(28)));
        assert_eq!(p.endianness(), None);
        match p.parse_next(&SHB_LE) {
            Ok(Parsed::Block { block: Block::SectionHeader(_), consumed: 28 }) => {}
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(p.endianness(), Some(Endianness::Little));
    }

    #[test]
    fn state_unchanged_on_error() {
        let mut p = StreamParser::<2>::new();
        let mut bad = SHB_LE;
        bad[24] = 0x20; // trailing length 32
        assert_eq!(
            p.parse_next(&bad),
            Err(Error::TrailingLengthMismatch { leading: 28, trailing: 32 })
        );
        assert_eq!(p.endianness(), None);
    }

    #[test]
    fn limits_builders() {
        let l = Limits::DEFAULT.with_max_block_len(64).with_max_options(1).with_max_name_records(2);
        assert_eq!((l.max_block_len, l.max_options, l.max_name_records), (64, 1, 2));
        assert_eq!(Limits::default(), Limits::DEFAULT);
    }

    #[test]
    fn zero_capacity_table_rejects_idb() {
        // SHB followed by a minimal IDB (20 octets).
        let mut buf = [0u8; 48];
        buf[..28].copy_from_slice(&SHB_LE);
        buf[28..48].copy_from_slice(&[1, 0, 0, 0, 20, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0]);
        let mut r = SliceReader::<0>::new(&buf);
        assert!(matches!(r.next(), Some(Ok(Block::SectionHeader(_)))));
        assert_eq!(r.next(), Some(Err(Error::InterfaceTableFull)));
        assert_eq!(r.next(), None);
        assert_eq!(r.position(), 28);
    }
}
