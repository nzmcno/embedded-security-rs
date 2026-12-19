//! Optional differential cross-check against the `ieee802154` crate (feature
//! `ieee802154-bridge`).
//!
//! Decodes the MHR with both this crate's parser and
//! `ieee802154::mac::Header` (via `byte::TryRead`, API verified against the
//! `ieee802154` 0.6.1 and `byte` 0.2.7 sources on 2026-12-19) and compares the
//! fields both crates model for frame versions 2003 and 2006. Useful in fuzzing
//! and regression tests to spot disagreements; it is not needed for analysis.
//!
//! Known, expected differences (reported as rejections, not disagreements):
//! `ieee802154` 0.6.1 decodes multipurpose/fragment/extended frame types with
//! the regular layout (this crate refuses them), requires a destination
//! address when PAN ID compression is set, and parses an auxiliary security
//! header in 2003-version frames (this crate reports them as not decoded).

use byte::TryRead;
use ieee802154::mac::{Address, Header};

use crate::mac::{parse_mac_frame, FcsMode, FrameVersion, MacAddress, MacHeader};
use crate::Error;

/// Header field on which the two decoders disagreed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Field {
    /// Frame type.
    FrameType,
    /// Security Enabled.
    Security,
    /// Frame Pending.
    FramePending,
    /// Acknowledgment Request.
    AckRequest,
    /// PAN ID Compression.
    PanIdCompression,
    /// Sequence number.
    SequenceNumber,
    /// Destination PAN and address.
    Destination,
    /// Source PAN (effective) and address.
    Source,
}

/// Outcome of a cross-check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CrossCheck {
    /// Both decoders agree on every compared field.
    Agree,
    /// The first field on which they disagree.
    Disagree(Field),
    /// Both decoders rejected the input.
    BothRejected,
    /// Only `ieee802154` rejected the input.
    OnlyUpstreamRejected,
    /// Only this crate rejected the input, with this error.
    OnlyLocalRejected(Error),
    /// Frame version 2015: not compared (the upstream crate does not model
    /// sequence number suppression or IEs).
    NotComparable,
}

/// Cross-check the MHR of `frame` (no FCS in the buffer).
#[must_use]
pub fn cross_check_header(frame: &[u8]) -> CrossCheck {
    let local = parse_mac_frame(frame, FcsMode::Absent);
    let upstream = <Header as TryRead<'_>>::try_read(frame, ());
    match (local, upstream) {
        (Err(_), Err(_)) => CrossCheck::BothRejected,
        (Err(e), Ok(_)) => CrossCheck::OnlyLocalRejected(e),
        (Ok(_), Err(_)) => CrossCheck::OnlyUpstreamRejected,
        (Ok(l), Ok((u, _consumed))) => compare(&l.header, &u),
    }
}

fn address_matches(pan: Option<u16>, addr: Option<MacAddress>, upstream: Option<Address>) -> bool {
    match (addr, upstream) {
        (None, None) => true,
        (Some(MacAddress::Short(a)), Some(Address::Short(p, s))) => pan == Some(p.0) && a == s.0,
        (Some(MacAddress::Extended(e)), Some(Address::Extended(p, x))) => {
            pan == Some(p.0) && e.get() == x.0
        }
        _ => false,
    }
}

fn compare(l: &MacHeader, u: &Header) -> CrossCheck {
    let fc = l.frame_control;
    if !matches!(
        fc.frame_version(),
        FrameVersion::Ieee2003 | FrameVersion::Ieee2006
    ) {
        return CrossCheck::NotComparable;
    }
    let checks = [
        (fc.frame_type().to_bits() == u.frame_type as u8, Field::FrameType),
        (fc.security_enabled() == u.auxiliary_security_header.is_some(), Field::Security),
        (fc.frame_pending() == u.frame_pending, Field::FramePending),
        (fc.ack_request() == u.ack_request, Field::AckRequest),
        (fc.pan_id_compression() == u.pan_id_compress, Field::PanIdCompression),
        (l.sequence_number == Some(u.seq), Field::SequenceNumber),
        (address_matches(l.dst_pan, l.dst_addr, u.destination), Field::Destination),
        (address_matches(l.src_pan_effective(), l.src_addr, u.source), Field::Source),
    ];
    for (ok, field) in checks {
        if !ok {
            return CrossCheck::Disagree(field);
        }
    }
    CrossCheck::Agree
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agrees_on_simple_data_frame() {
        // Same layout as the example in the ieee802154 0.6.1 docs, re-derived:
        // FC 0x9801 (data, short dst/src, version 2006), seq 0,
        // dst PAN 0x3412, dst 0x7856, src PAN 0x3412, src 0xBC9A, payload.
        let bytes = [
            0x01, 0x98, 0x00, 0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x9A, 0xBC, 0xDE, 0xF0,
        ];
        assert_eq!(cross_check_header(&bytes), CrossCheck::Agree);
    }

    #[test]
    fn empty_input_rejected_by_both() {
        assert_eq!(cross_check_header(&[]), CrossCheck::BothRejected);
    }
}
