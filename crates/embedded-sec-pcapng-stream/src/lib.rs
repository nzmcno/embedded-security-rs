//! `embedded-sec-pcapng-stream`: allocation-free, bounded pcapng block
//! parsing and minimal writing for `no_std` targets.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! Format reference: IETF Internet-Draft `draft-ietf-opsawg-pcapng-06`
//! (September 2026). Classic libpcap files are out of scope.
//!
//! # Reading
//!
//! * [`SliceReader`]: lazy iterator over a complete `&[u8]`, yielding
//!   `Result<Block, Error>` and stopping after the first error.
//! * [`StreamParser`]: incremental parser over a caller-managed buffer;
//!   returns [`Parsed::NeedMore`] with the minimum total buffer length when
//!   a block is incomplete, never copying input.
//!
//! Both validate block framing (length >= 12, multiple of 4, trailing
//! length, [`Limits::max_block_len`]), section byte order, options (bounded
//! TLV iteration), Name Resolution records and interface references
//! against a fixed-capacity per-section interface table (`MAX_IF`).
//!
//! # Writing
//!
//! [`writer`] emits little-endian SHB, IDB (optional `if_tsresol`) and EPB
//! blocks into `&mut [u8]` and returns the octets written.
//!
//! # Privacy
//!
//! `Debug` output never contains packet data, option values, name
//! resolution addresses/names or unknown block bodies. Decryption Secrets
//! Blocks expose only their type and lengths.
//!
//! ```rust,ignore
//! use embedded_sec_pcapng_stream::{writer, Block, SliceReader, TsResolution};
//!
//! let mut buf = [0u8; 128];
//! let mut n = writer::write_section_header(&mut buf)?;
//! n += writer::write_interface_description(&mut buf[n..], 1, 0, Some(TsResolution::NANOSECONDS))?;
//! n += writer::write_enhanced_packet(&mut buf[n..], 0, 1_000, 4, &[1, 2, 3, 4])?;
//! for block in SliceReader::<4>::new(&buf[..n]) {
//!     if let Block::EnhancedPacket(epb) = block? {
//!         assert_eq!(epb.data, &[1, 2, 3, 4]);
//!         assert_eq!(epb.timestamp_ns()?, 1_000);
//!     }
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod blocks;
mod endian;
mod error;
mod nrb;
mod options;
mod parser;
mod time;
pub mod writer;

pub use blocks::{
    Block, BlockType, DecryptionSecrets, EnhancedPacket, InterfaceDescription, InterfaceStatistics,
    NameResolution, SecretsType, SectionHeader, SectionLength, SimplePacket, UnknownBlock, BLOCK_TYPE_CUSTOM_COPY,
    BLOCK_TYPE_CUSTOM_NO_COPY, BLOCK_TYPE_DSB, BLOCK_TYPE_EPB, BLOCK_TYPE_IDB, BLOCK_TYPE_ISB, BLOCK_TYPE_NRB,
    BLOCK_TYPE_PACKET, BLOCK_TYPE_SHB, BLOCK_TYPE_SPB, MIN_BLOCK_LEN,
};
pub use endian::{Endianness, BYTE_ORDER_MAGIC};
pub use error::Error;
pub use nrb::{
    NameIter, NameRecord, NameRecordIter, NameRecordType, NameRecords, NRB_RECORD_END, NRB_RECORD_EUI48,
    NRB_RECORD_EUI64, NRB_RECORD_IPV4, NRB_RECORD_IPV6,
};
pub use options::{
    OptionIter, Options, PcapngOption, EPB_FLAGS, IF_TSOFFSET, IF_TSRESOL, OPT_COMMENT, OPT_CUSTOM_BIN_COPY,
    OPT_CUSTOM_BIN_NO_COPY, OPT_CUSTOM_STR_COPY, OPT_CUSTOM_STR_NO_COPY, OPT_ENDOFOPT,
};
pub use parser::{Limits, Parsed, SliceReader, StreamParser};
pub use time::{InterfaceInfo, TsResolution};
