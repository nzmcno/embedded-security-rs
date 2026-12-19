//! Bounded, header-aware frame walking with in-place redaction.
//!
//! Each walker masks the address fields of the header it recognises, then
//! hands the rest of the frame either to the next walker or to `finish`,
//! which applies the payload or fallback action. All offsets are computed with
//! saturating arithmetic and every access goes through `get`/`get_mut`, so a
//! short or malformed frame can only end up in the fallback path, never in a
//! panic.

use crate::checksum::ipv4_header_checksum;
use crate::mask::{self, Masked};
use crate::pseudonym::{PseudonymKey, IPV4_DOMAIN, IPV6_DOMAIN};
use crate::{
    FallbackAction, IpAction, Layer, PayloadAction, RedactionPolicy, RedactionReport, Unparsed,
    UnparsedReason,
};

/// Maximum number of stacked VLAN tags (802.1Q / 802.1ad) walked.
pub const MAX_VLAN_TAGS: usize = 2;
/// Maximum number of IPv6 extension headers walked.
pub const MAX_IPV6_EXTENSION_HEADERS: usize = 4;

const ETHERNET_HEADER_LEN: usize = 14;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_IPV6: u16 = 0x86DD;
const TPID_8021Q: u16 = 0x8100;
const TPID_8021AD: u16 = 0x88A8;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;
const IPV6_HOP_BY_HOP: u8 = 0;
const IPV6_FRAGMENT: u8 = 44;
const LLC_SNAP_RFC1042: [u8; 6] = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00];

/// Per-call state shared by the walkers.
pub(crate) struct Ctx<'a> {
    pub(crate) policy: &'a RedactionPolicy,
    pub(crate) key: Option<&'a PseudonymKey>,
    pub(crate) report: RedactionReport,
}

/// What follows the last recognised header.
#[derive(Clone, Copy)]
enum Tail {
    /// Payload: handled by `policy.payload`.
    Payload,
    /// Unclassified bytes: handled by `policy.unparsed` and reported.
    Unparsed(Layer, UnparsedReason),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IpVersion {
    V4,
    V6,
}

fn at(base: usize, n: usize) -> usize {
    base.saturating_add(n)
}

fn array_at<const N: usize>(frame: &[u8], offset: usize) -> Option<[u8; N]> {
    let src = frame.get(offset..offset.checked_add(N)?)?;
    let mut out = [0u8; N];
    out.copy_from_slice(src);
    Some(out)
}

fn has(frame: &[u8], offset: usize, n: usize) -> bool {
    offset.checked_add(n).is_some_and(|end| end <= frame.len())
}

fn zero_from(frame: &mut [u8], start: usize, ctx: &mut Ctx<'_>) {
    if let Some(region) = frame.get_mut(start..) {
        region.fill(0);
        ctx.report.bytes_zeroed = ctx.report.bytes_zeroed.saturating_add(region.len());
    }
}

/// Applies the payload or fallback action to `frame[start..]` and returns the
/// new frame length (never larger than `frame.len()`).
fn finish(frame: &mut [u8], start: usize, tail: Tail, ctx: &mut Ctx<'_>) -> usize {
    let len = frame.len();
    let start = start.min(len);
    match tail {
        Tail::Payload => match ctx.policy.payload {
            PayloadAction::Keep => len,
            PayloadAction::Zero => {
                zero_from(frame, start, ctx);
                len
            }
            PayloadAction::Truncate => start,
        },
        Tail::Unparsed(layer, reason) => {
            ctx.report.unparsed = Some(Unparsed {
                layer,
                reason,
                offset: start,
            });
            match ctx.policy.unparsed {
                FallbackAction::Truncate => start,
                FallbackAction::Zero => {
                    zero_from(frame, start, ctx);
                    len
                }
                FallbackAction::Drop => {
                    zero_from(frame, 0, ctx);
                    0
                }
            }
        }
    }
}

fn unparsed(
    frame: &mut [u8],
    start: usize,
    layer: Layer,
    reason: UnparsedReason,
    ctx: &mut Ctx<'_>,
) -> usize {
    finish(frame, start, Tail::Unparsed(layer, reason), ctx)
}

fn record_mac(outcome: Masked, ctx: &mut Ctx<'_>) {
    match outcome {
        Masked::No => {}
        Masked::Yes => {
            ctx.report.mac_addresses_masked = ctx.report.mac_addresses_masked.saturating_add(1);
        }
        Masked::Fallback => {
            ctx.report.mac_addresses_masked = ctx.report.mac_addresses_masked.saturating_add(1);
            ctx.report.pseudonymize_fallbacks = ctx.report.pseudonymize_fallbacks.saturating_add(1);
        }
    }
}

fn record_ip(outcome: Masked, ctx: &mut Ctx<'_>) {
    match outcome {
        Masked::No => {}
        Masked::Yes => {
            ctx.report.ip_addresses_masked = ctx.report.ip_addresses_masked.saturating_add(1);
        }
        Masked::Fallback => {
            ctx.report.ip_addresses_masked = ctx.report.ip_addresses_masked.saturating_add(1);
            ctx.report.pseudonymize_fallbacks = ctx.report.pseudonymize_fallbacks.saturating_add(1);
        }
    }
}

/// Masks the 6-byte MAC field at `offset` if it is fully present.
fn mask_mac_at(frame: &mut [u8], offset: usize, ctx: &mut Ctx<'_>) {
    let Some(end) = offset.checked_add(6) else {
        return;
    };
    if let Some(addr) = frame.get_mut(offset..end) {
        let outcome = mask::mac(addr, ctx.policy.mac, ctx.policy.preserve_mac_flag_bits, ctx.key);
        record_mac(outcome, ctx);
    }
}

/// Masks an IPv4 (4-byte) or IPv6 (16-byte) address at `offset` if present.
/// Returns `true` if the field was changed by policy.
fn mask_ip_at(frame: &mut [u8], offset: usize, version: IpVersion, ctx: &mut Ctx<'_>) -> bool {
    let (len, action, domain): (usize, IpAction, &[u8]) = match version {
        IpVersion::V4 => (4, ctx.policy.ipv4, IPV4_DOMAIN),
        IpVersion::V6 => (16, ctx.policy.ipv6, IPV6_DOMAIN),
    };
    let Some(end) = offset.checked_add(len) else {
        return false;
    };
    let Some(addr) = frame.get_mut(offset..end) else {
        return false;
    };
    let outcome = mask::ip(addr, action, domain, ctx.key);
    record_ip(outcome, ctx);
    outcome != Masked::No
}

// ---------------------------------------------------------------------------
// Link layers
// ---------------------------------------------------------------------------

/// Ethernet II with up to [`MAX_VLAN_TAGS`] 802.1Q/802.1ad tags.
pub(crate) fn ethernet(frame: &mut [u8], ctx: &mut Ctx<'_>) -> usize {
    if frame.len() < ETHERNET_HEADER_LEN {
        return unparsed(frame, 0, Layer::Ethernet, UnparsedReason::Truncated, ctx);
    }
    mask_mac_at(frame, 0, ctx); // destination
    mask_mac_at(frame, 6, ctx); // source
    let mut type_pos = 12usize;
    let mut layer = Layer::Ethernet;
    let mut tags = 0usize;
    // Each iteration either returns or consumes one tag, and at most
    // MAX_VLAN_TAGS tags are consumed, so the loop always returns.
    for _ in 0..=MAX_VLAN_TAGS {
        let Some(type_bytes) = array_at::<2>(frame, type_pos) else {
            // Unreachable: the TPID check below guarantees 4 more bytes.
            return unparsed(frame, type_pos, Layer::Vlan, UnparsedReason::Truncated, ctx);
        };
        let ethertype = u16::from_be_bytes(type_bytes);
        if ethertype != TPID_8021Q && ethertype != TPID_8021AD {
            return l3(frame, at(type_pos, 2), ethertype, layer, ctx);
        }
        if tags >= MAX_VLAN_TAGS {
            return unparsed(frame, type_pos, Layer::Vlan, UnparsedReason::Unsupported, ctx);
        }
        // Tag = TPID (2) + TCI (2); the next EtherType follows the TCI.
        let tag_body = at(type_pos, 2);
        if !has(frame, tag_body, 4) {
            return unparsed(frame, tag_body, Layer::Vlan, UnparsedReason::Truncated, ctx);
        }
        type_pos = at(type_pos, 4);
        layer = Layer::Vlan;
        tags += 1;
    }
    unparsed(frame, type_pos, Layer::Vlan, UnparsedReason::Unsupported, ctx)
}

/// Dispatches on an EtherType. `outer` names the layer that carried it.
fn l3(frame: &mut [u8], start: usize, ethertype: u16, outer: Layer, ctx: &mut Ctx<'_>) -> usize {
    match ethertype {
        ETHERTYPE_IPV4 => ipv4(frame, start, ctx),
        ETHERTYPE_IPV6 => ipv6(frame, start, ctx),
        ETHERTYPE_ARP => arp(frame, start, ctx),
        // Includes IEEE 802.3 length values (< 0x0600) carrying LLC.
        _ => unparsed(frame, start, outer, UnparsedReason::Unsupported, ctx),
    }
}

/// Raw IPv4 or IPv6 packet (version taken from the first nibble).
pub(crate) fn raw_ip(frame: &mut [u8], ctx: &mut Ctx<'_>) -> usize {
    match frame.first().map(|b| b >> 4) {
        Some(4) => ipv4(frame, 0, ctx),
        Some(6) => ipv6(frame, 0, ctx),
        Some(_) => unparsed(frame, 0, Layer::Ip, UnparsedReason::Malformed, ctx),
        None => unparsed(frame, 0, Layer::Ip, UnparsedReason::Truncated, ctx),
    }
}

/// Radiotap header (version 0, little-endian length) followed by 802.11.
pub(crate) fn radiotap(frame: &mut [u8], ctx: &mut Ctx<'_>) -> usize {
    let Some(h) = array_at::<8>(frame, 0) else {
        return unparsed(frame, 0, Layer::Radiotap, UnparsedReason::Truncated, ctx);
    };
    if h[0] != 0 {
        return unparsed(frame, 0, Layer::Radiotap, UnparsedReason::Unsupported, ctx);
    }
    let it_len = usize::from(u16::from_le_bytes([h[2], h[3]]));
    if it_len < 8 {
        return unparsed(frame, 0, Layer::Radiotap, UnparsedReason::Malformed, ctx);
    }
    if it_len > frame.len() {
        return unparsed(frame, 0, Layer::Radiotap, UnparsedReason::Truncated, ctx);
    }
    ieee80211(frame, it_len, ctx)
}

/// IEEE 802.11 MAC frame starting at `s` (IEEE 802.11-2020 §9.2, §9.3).
pub(crate) fn ieee80211(frame: &mut [u8], s: usize, ctx: &mut Ctx<'_>) -> usize {
    let Some(fc) = array_at::<2>(frame, s) else {
        return unparsed(frame, s, Layer::Ieee80211, UnparsedReason::Truncated, ctx);
    };
    let protocol_version = fc[0] & 0x03;
    let frame_type = (fc[0] >> 2) & 0x03;
    let subtype = fc[0] >> 4;
    let to_ds = fc[1] & 0x01 != 0;
    let from_ds = fc[1] & 0x02 != 0;
    let protected = fc[1] & 0x40 != 0;
    let order = fc[1] & 0x80 != 0;
    if protocol_version != 0 {
        return unparsed(frame, s, Layer::Ieee80211, UnparsedReason::Unsupported, ctx);
    }
    let addr1 = at(s, 4);
    let addr2 = at(s, 10);
    let addr3 = at(s, 16);
    match frame_type {
        // Management: FC, duration, addr1-3, sequence control (+ HT Control
        // when the +HTC/Order bit is set).
        0 => {
            let hdr = if order { 28 } else { 24 };
            if !has(frame, s, hdr) {
                return unparsed(frame, s, Layer::Ieee80211, UnparsedReason::Truncated, ctx);
            }
            mask_mac_at(frame, addr1, ctx);
            mask_mac_at(frame, addr2, ctx);
            mask_mac_at(frame, addr3, ctx);
            // The body (fixed fields + information elements, or ciphertext for
            // protected frames) is treated as payload; it is not parsed.
            finish(frame, at(s, hdr), Tail::Payload, ctx)
        }
        // Control.
        1 => {
            let hdr = match subtype {
                // CTS (12) and ACK (13): receiver address only.
                12 | 13 => 10,
                // Beamforming Report Poll (4), VHT/HE NDP Announcement (5),
                // BlockAckReq (8), BlockAck (9), PS-Poll (10), RTS (11),
                // CF-End (14), CF-End+CF-Ack (15): addr1 and addr2.
                4 | 5 | 8 | 9 | 10 | 11 | 14 | 15 => 16,
                // Reserved, Trigger, extension and wrapper frames: unsupported.
                _ => {
                    let reason = UnparsedReason::Unsupported;
                    return unparsed(frame, addr1, Layer::Ieee80211, reason, ctx);
                }
            };
            if !has(frame, s, hdr) {
                return unparsed(frame, s, Layer::Ieee80211, UnparsedReason::Truncated, ctx);
            }
            mask_mac_at(frame, addr1, ctx);
            if hdr == 16 {
                mask_mac_at(frame, addr2, ctx);
            }
            finish(frame, at(s, hdr), Tail::Payload, ctx)
        }
        // Data.
        2 => ieee80211_data(frame, s, subtype, to_ds && from_ds, protected, order, ctx),
        // Extension frames (type 3): format not supported.
        _ => unparsed(frame, at(s, 2), Layer::Ieee80211, UnparsedReason::Unsupported, ctx),
    }
}

fn ieee80211_data(
    frame: &mut [u8],
    s: usize,
    subtype: u8,
    four_address: bool,
    protected: bool,
    order: bool,
    ctx: &mut Ctx<'_>,
) -> usize {
    // FC(2) duration(2) addr1(6) addr2(6) addr3(6) seq(2) [addr4(6)] [QoS(2)] [HTC(4)].
    let mut hdr = if four_address { 30 } else { 24 };
    let qos = subtype & 0x08 != 0;
    let mut amsdu = false;
    if qos {
        let Some(qos_ctl) = array_at::<2>(frame, at(s, hdr)) else {
            return unparsed(frame, s, Layer::Ieee80211, UnparsedReason::Truncated, ctx);
        };
        // A-MSDU Present is bit 7 of the QoS Control field (first octet, little-endian).
        amsdu = qos_ctl[0] & 0x80 != 0;
        hdr += 2;
        if order {
            hdr += 4; // HT Control
        }
    }
    if !has(frame, s, hdr) {
        return unparsed(frame, s, Layer::Ieee80211, UnparsedReason::Truncated, ctx);
    }
    mask_mac_at(frame, at(s, 4), ctx);
    mask_mac_at(frame, at(s, 10), ctx);
    mask_mac_at(frame, at(s, 16), ctx);
    if four_address {
        mask_mac_at(frame, at(s, 24), ctx);
    }
    let body = at(s, hdr);
    // Null-function subtypes (bit 2 of the subtype set) carry no body.
    if subtype & 0x04 != 0 || body >= frame.len() {
        return finish(frame, body, Tail::Payload, ctx);
    }
    if protected {
        // Security header + ciphertext: opaque payload.
        return finish(frame, body, Tail::Payload, ctx);
    }
    if amsdu {
        // Subframe headers inside the body carry further addresses.
        return unparsed(frame, body, Layer::Ieee80211, UnparsedReason::Unsupported, ctx);
    }
    match array_at::<8>(frame, body) {
        Some(llc) if llc[..6] == LLC_SNAP_RFC1042 => {
            let ethertype = u16::from_be_bytes([llc[6], llc[7]]);
            l3(frame, at(body, 8), ethertype, Layer::Llc, ctx)
        }
        _ => unparsed(frame, body, Layer::Llc, UnparsedReason::Unsupported, ctx),
    }
}

// ---------------------------------------------------------------------------
// Network layer
// ---------------------------------------------------------------------------

/// ARP for Ethernet/IPv4 (RFC 826): sender/target hardware and protocol addresses.
fn arp(frame: &mut [u8], s: usize, ctx: &mut Ctx<'_>) -> usize {
    let Some(h) = array_at::<8>(frame, s) else {
        return unparsed(frame, s, Layer::Arp, UnparsedReason::Truncated, ctx);
    };
    let htype = u16::from_be_bytes([h[0], h[1]]);
    let ptype = u16::from_be_bytes([h[2], h[3]]);
    if htype != 1 || ptype != ETHERTYPE_IPV4 || h[4] != 6 || h[5] != 4 {
        return unparsed(frame, at(s, 8), Layer::Arp, UnparsedReason::Unsupported, ctx);
    }
    if !has(frame, s, 28) {
        return unparsed(frame, at(s, 8), Layer::Arp, UnparsedReason::Truncated, ctx);
    }
    mask_mac_at(frame, at(s, 8), ctx); // sender hardware address
    mask_ip_at(frame, at(s, 14), IpVersion::V4, ctx); // sender protocol address
    mask_mac_at(frame, at(s, 18), ctx); // target hardware address
    mask_ip_at(frame, at(s, 24), IpVersion::V4, ctx); // target protocol address
    finish(frame, at(s, 28), Tail::Payload, ctx)
}

/// IPv4 header (RFC 791 §3.1).
fn ipv4(frame: &mut [u8], s: usize, ctx: &mut Ctx<'_>) -> usize {
    let Some(h) = array_at::<20>(frame, s) else {
        return unparsed(frame, s, Layer::Ipv4, UnparsedReason::Truncated, ctx);
    };
    if h[0] >> 4 != 4 {
        return unparsed(frame, s, Layer::Ipv4, UnparsedReason::Malformed, ctx);
    }
    let ihl = usize::from(h[0] & 0x0F) * 4;
    let fragment_offset = u16::from_be_bytes([h[6], h[7]]) & 0x1FFF;
    let protocol = h[9];

    let mut changed = mask_ip_at(frame, at(s, 12), IpVersion::V4, ctx);
    changed |= mask_ip_at(frame, at(s, 16), IpVersion::V4, ctx);

    let fixed_end = at(s, 20);
    if ihl < 20 {
        return unparsed(frame, fixed_end, Layer::Ipv4, UnparsedReason::Malformed, ctx);
    }
    let hdr_end = at(s, ihl);
    if hdr_end > frame.len() {
        return unparsed(frame, fixed_end, Layer::Ipv4, UnparsedReason::Truncated, ctx);
    }
    // Options such as Record Route and Timestamp carry addresses. Zeroing turns
    // them into End-of-Option-List octets, which is still a valid encoding.
    if ihl > 20 && ctx.policy.ipv4 != IpAction::Keep {
        if let Some(options) = frame.get_mut(fixed_end..hdr_end) {
            options.fill(0);
            ctx.report.bytes_zeroed = ctx.report.bytes_zeroed.saturating_add(options.len());
            changed = true;
        }
    }
    if changed && ctx.policy.recompute_ipv4_checksum {
        let checksum = frame.get(s..hdr_end).and_then(ipv4_header_checksum);
        if let (Some(c), Some(field)) = (checksum, frame.get_mut(at(s, 10)..at(s, 12))) {
            field.copy_from_slice(&c.to_be_bytes());
            ctx.report.ipv4_checksums_recomputed = ctx.report.ipv4_checksums_recomputed.saturating_add(1);
        }
    }
    if fragment_offset != 0 {
        // Non-first fragment: no transport header to anchor on.
        return unparsed(frame, hdr_end, Layer::Ipv4, UnparsedReason::Unsupported, ctx);
    }
    transport(frame, hdr_end, protocol, IpVersion::V4, Layer::Ipv4, ctx)
}

/// IPv6 header (RFC 8200 §3) plus Hop-by-Hop and Fragment extension headers (§4).
fn ipv6(frame: &mut [u8], s: usize, ctx: &mut Ctx<'_>) -> usize {
    let Some(h) = array_at::<40>(frame, s) else {
        return unparsed(frame, s, Layer::Ipv6, UnparsedReason::Truncated, ctx);
    };
    if h[0] >> 4 != 6 {
        return unparsed(frame, s, Layer::Ipv6, UnparsedReason::Malformed, ctx);
    }
    mask_ip_at(frame, at(s, 8), IpVersion::V6, ctx);
    mask_ip_at(frame, at(s, 24), IpVersion::V6, ctx);

    let mut next = h[6];
    let mut pos = at(s, 40);
    for _ in 0..MAX_IPV6_EXTENSION_HEADERS {
        match next {
            IPV6_HOP_BY_HOP => {
                let Some(ext) = array_at::<2>(frame, pos) else {
                    return unparsed(frame, pos, Layer::Ipv6Extension, UnparsedReason::Truncated, ctx);
                };
                // Hdr Ext Len counts 8-octet units beyond the first 8 octets.
                let len = (usize::from(ext[1]) + 1) * 8;
                if !has(frame, pos, len) {
                    return unparsed(frame, pos, Layer::Ipv6Extension, UnparsedReason::Truncated, ctx);
                }
                next = ext[0];
                pos = at(pos, len);
            }
            IPV6_FRAGMENT => {
                let Some(ext) = array_at::<8>(frame, pos) else {
                    return unparsed(frame, pos, Layer::Ipv6Extension, UnparsedReason::Truncated, ctx);
                };
                let offset = u16::from_be_bytes([ext[2], ext[3]]) >> 3;
                if offset != 0 {
                    return unparsed(frame, at(pos, 8), Layer::Ipv6Extension, UnparsedReason::Unsupported, ctx);
                }
                next = ext[0];
                pos = at(pos, 8);
            }
            _ => return transport(frame, pos, next, IpVersion::V6, Layer::Ipv6, ctx),
        }
    }
    // Still an extension header after the walk limit.
    match next {
        IPV6_HOP_BY_HOP | IPV6_FRAGMENT => {
            unparsed(frame, pos, Layer::Ipv6Extension, UnparsedReason::Unsupported, ctx)
        }
        _ => transport(frame, pos, next, IpVersion::V6, Layer::Ipv6, ctx),
    }
}

// ---------------------------------------------------------------------------
// Transport layer
// ---------------------------------------------------------------------------

fn transport(
    frame: &mut [u8],
    s: usize,
    protocol: u8,
    version: IpVersion,
    outer: Layer,
    ctx: &mut Ctx<'_>,
) -> usize {
    match protocol {
        IP_PROTO_TCP => tcp(frame, s, ctx),
        IP_PROTO_UDP => udp(frame, s, version, ctx),
        // ICMP (errors quote inner headers), IPv6 Routing / Destination
        // Options, ESP, AH, ... are not walked.
        _ => unparsed(frame, s, outer, UnparsedReason::Unsupported, ctx),
    }
}

/// TCP header (RFC 9293 §3.1): payload starts at Data Offset × 4.
fn tcp(frame: &mut [u8], s: usize, ctx: &mut Ctx<'_>) -> usize {
    let Some(h) = array_at::<20>(frame, s) else {
        return unparsed(frame, s, Layer::Tcp, UnparsedReason::Truncated, ctx);
    };
    let data_offset = usize::from(h[12] >> 4) * 4;
    let fixed_end = at(s, 20);
    if data_offset < 20 {
        return unparsed(frame, fixed_end, Layer::Tcp, UnparsedReason::Malformed, ctx);
    }
    if !has(frame, s, data_offset) {
        return unparsed(frame, fixed_end, Layer::Tcp, UnparsedReason::Truncated, ctx);
    }
    finish(frame, at(s, data_offset), Tail::Payload, ctx)
}

/// UDP header (RFC 768): 8 bytes.
fn udp(frame: &mut [u8], s: usize, version: IpVersion, ctx: &mut Ctx<'_>) -> usize {
    if !has(frame, s, 8) {
        return unparsed(frame, s, Layer::Udp, UnparsedReason::Truncated, ctx);
    }
    if version == IpVersion::V4 && ctx.policy.zero_udp_checksum_ipv4 {
        if let Some(field) = frame.get_mut(at(s, 6)..at(s, 8)) {
            if field.iter().any(|&b| b != 0) {
                field.fill(0);
                ctx.report.udp_checksums_zeroed = ctx.report.udp_checksums_zeroed.saturating_add(1);
            }
        }
    }
    finish(frame, at(s, 8), Tail::Payload, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(frame: &mut [u8], policy: &RedactionPolicy, f: fn(&mut [u8], &mut Ctx<'_>) -> usize) -> RedactionReport {
        let mut ctx = Ctx {
            policy,
            key: None,
            report: RedactionReport::new(frame.len()),
        };
        let n = f(frame, &mut ctx);
        ctx.report.new_len = n;
        ctx.report
    }

    #[test]
    fn finish_payload_actions() {
        let mut p = RedactionPolicy::strict();
        let mut ctx = Ctx { policy: &p, key: None, report: RedactionReport::new(4) };
        let mut f = [1u8, 2, 3, 4];
        assert_eq!(finish(&mut f, 2, Tail::Payload, &mut ctx), 2);
        p.payload = PayloadAction::Zero;
        let mut ctx = Ctx { policy: &p, key: None, report: RedactionReport::new(4) };
        assert_eq!(finish(&mut f, 2, Tail::Payload, &mut ctx), 4);
        assert_eq!(f, [1, 2, 0, 0]);
        assert_eq!(ctx.report.bytes_zeroed, 2);
        p.payload = PayloadAction::Keep;
        let mut ctx = Ctx { policy: &p, key: None, report: RedactionReport::new(4) };
        assert_eq!(finish(&mut f, 9, Tail::Payload, &mut ctx), 4);
    }

    #[test]
    fn finish_fallback_actions() {
        let mut p = RedactionPolicy::strict();
        let tail = Tail::Unparsed(Layer::Ipv4, UnparsedReason::Unsupported);
        let mut f = [1u8, 2, 3, 4];
        let mut ctx = Ctx { policy: &p, key: None, report: RedactionReport::new(4) };
        assert_eq!(finish(&mut f, 1, tail, &mut ctx), 1);
        assert_eq!(ctx.report.unparsed.map(|u| u.offset), Some(1));
        p.unparsed = FallbackAction::Zero;
        let mut ctx = Ctx { policy: &p, key: None, report: RedactionReport::new(4) };
        assert_eq!(finish(&mut f, 1, tail, &mut ctx), 4);
        assert_eq!(f, [1, 0, 0, 0]);
        p.unparsed = FallbackAction::Drop;
        let mut f = [1u8, 2, 3, 4];
        let mut ctx = Ctx { policy: &p, key: None, report: RedactionReport::new(4) };
        assert_eq!(finish(&mut f, 3, tail, &mut ctx), 0);
        assert_eq!(f, [0; 4]);
    }

    #[test]
    fn vlan_limit_is_enforced() {
        // dst, src, then three 802.1Q tags (TPID 8100, TCI 0001) and EtherType IPv4.
        let mut f = [0u8; 12 + 4 * 3 + 2];
        f[0..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1]);
        for i in 0..3 {
            let o = 12 + 4 * i;
            f[o..o + 4].copy_from_slice(&[0x81, 0x00, 0x00, 0x01]);
        }
        f[24..26].copy_from_slice(&[0x08, 0x00]);
        let r = run(&mut f, &RedactionPolicy::strict(), ethernet);
        let u = r.unparsed.unwrap();
        assert_eq!(u.layer, Layer::Vlan);
        assert_eq!(u.reason, UnparsedReason::Unsupported);
        assert_eq!(u.offset, 20); // third TPID
        assert_eq!(r.new_len, 20);
    }

    #[test]
    fn ipv6_extension_limit_is_enforced() {
        // IPv6 header with next header = Hop-by-Hop, followed by 5 minimal
        // (8-byte) Hop-by-Hop headers chained to each other, then nothing.
        let mut f = [0u8; 40 + 5 * 8];
        f[0] = 0x60;
        f[6] = IPV6_HOP_BY_HOP;
        for i in 0..5 {
            let o = 40 + 8 * i;
            f[o] = IPV6_HOP_BY_HOP; // next header
            f[o + 1] = 0; // length: 8 octets
        }
        let r = run(&mut f, &RedactionPolicy::strict(), raw_ip);
        let u = r.unparsed.unwrap();
        assert_eq!(u.layer, Layer::Ipv6Extension);
        assert_eq!(u.offset, 40 + 4 * 8);
    }
}
