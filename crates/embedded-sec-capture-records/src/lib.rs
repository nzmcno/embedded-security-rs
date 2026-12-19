//! `embedded-sec-capture-records`: bounded capture metadata records and an
//! allocation-free classic pcap (libpcap 2.4) streaming writer and reader for
//! `no_std` targets.
//!
//! - [`CaptureRecordMeta`]: metadata-only record (timestamp, interface, link
//!   type, captured/original length, direction, channel, RSSI) with a fixed
//!   28-byte encoding, for logs that must not hold packet bytes.
//! - [`PcapWriter`]: writes the 24-byte file header and 16-byte record headers
//!   plus data into any [`ByteSink`] — a caller buffer ([`SliceSink`]), a
//!   `Vec<u8>` (`alloc`), or an `embedded_io::Write` (`embedded-io` feature).
//!   Truncates to SnapLen while recording the original length.
//! - [`PcapReader`] / [`validate_pcap`]: lazy, zero-copy, bounded reader for
//!   both byte orders and both timestamp resolutions.
//!
//! Format: draft-ietf-opsawg-pcap (§4 file header, §5 record) and the
//! tcpdump.org LINKTYPE registry; independently implemented.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_capture_records::{LinkType, PcapHeader, PcapWriter, SliceSink, Timestamp};
//!
//! let mut chunk = [0u8; 2048];
//! let header = PcapHeader::new(LinkType::Ethernet, 1514)?;
//! let mut writer = PcapWriter::new(SliceSink::new(&mut chunk), header)?;
//! writer.write_packet(Timestamp::from_unix_micros(1_700_000_000_000_000)?, &frame)?;
//! flush_to_storage(writer.sink().filled());
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod error;
mod header;
mod linktype;
mod meta;
mod reader;
mod sink;
mod time;
mod writer;

pub use error::{Error, WriteError};
pub use header::{
    Endianness, PcapHeader, RecordHeader, TimestampResolution, DEFAULT_SNAPLEN, FILE_HEADER_LEN,
    MAGIC_MICROS, MAGIC_NANOS, RECORD_HEADER_LEN, VERSION_MAJOR, VERSION_MINOR,
};
pub use linktype::{LinkType, LinkTypeField};
pub use meta::{CaptureRecordMeta, Direction, META_RECORD_LEN, META_VERSION};
pub use reader::{validate_pcap, PcapReader, PcapRecord, PcapSummary, ReadLimits};
#[cfg(feature = "embedded-io")]
pub use sink::{EmbeddedIoSink, EmbeddedIoSinkError};
pub use sink::{BufferFull, ByteSink, SliceSink};
pub use time::Timestamp;
pub use writer::PcapWriter;
