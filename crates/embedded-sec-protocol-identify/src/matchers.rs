//! Byte-level matchers. Each matcher is a pure function of the payload that
//! returns `Some(Hit)` only when its documented rule holds. All reads use
//! `get`/`first_chunk`; every scan is bounded.
//!
//! Rules are paraphrased from the cited specifications; see
//! `docs/design.md` for the per-protocol `Evidence::value` meaning.

use crate::types::{Confidence, Evidence, Protocol};

/// Result of one matcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Hit {
    pub(crate) confidence: Confidence,
    pub(crate) evidence: Evidence,
}

const fn hit(
    confidence: Confidence,
    rule: &'static str,
    start: usize,
    end: usize,
    value: Option<u32>,
) -> Option<Hit> {
    Some(Hit {
        confidence,
        evidence: Evidence::new(rule, start, end, value),
    })
}

/// One row of the matcher table.
pub(crate) struct Entry {
    pub(crate) protocol: Protocol,
    pub(crate) tcp: bool,
    pub(crate) udp: bool,
    /// IANA well-known/registered ports, used only for `port_hint_consistent`.
    pub(crate) ports: &'static [u16],
    pub(crate) matcher: fn(&[u8]) -> Option<Hit>,
}

/// Matcher table, in [`Protocol::ALL`] order.
pub(crate) static TABLE: [Entry; Protocol::COUNT] = [
    Entry { protocol: Protocol::Tls, tcp: true, udp: false, ports: &[443, 465, 636, 853, 993, 995, 5061, 8883], matcher: tls },
    Entry { protocol: Protocol::Ssh, tcp: true, udp: false, ports: &[22], matcher: ssh },
    Entry { protocol: Protocol::Http1, tcp: true, udp: false, ports: &[80, 8080], matcher: http1 },
    Entry { protocol: Protocol::Http2, tcp: true, udp: false, ports: &[80, 443, 8080], matcher: http2 },
    Entry { protocol: Protocol::Dns, tcp: false, udp: true, ports: &[53, 5353], matcher: dns },
    Entry { protocol: Protocol::Mqtt, tcp: true, udp: false, ports: &[1883], matcher: mqtt },
    Entry { protocol: Protocol::ModbusTcp, tcp: true, udp: false, ports: &[502], matcher: modbus_tcp },
    Entry { protocol: Protocol::Coap, tcp: false, udp: true, ports: &[5683], matcher: coap },
    Entry { protocol: Protocol::Ntp, tcp: false, udp: true, ports: &[123], matcher: ntp },
    Entry { protocol: Protocol::Ssdp, tcp: false, udp: true, ports: &[1900], matcher: ssdp },
    Entry { protocol: Protocol::Smb2, tcp: true, udp: false, ports: &[445], matcher: smb2 },
    Entry { protocol: Protocol::Rdp, tcp: true, udp: false, ports: &[3389], matcher: rdp },
    Entry { protocol: Protocol::Dhcp, tcp: false, udp: true, ports: &[67, 68], matcher: dhcp },
    Entry { protocol: Protocol::Stun, tcp: true, udp: true, ports: &[3478], matcher: stun },
    Entry { protocol: Protocol::Quic, tcp: false, udp: true, ports: &[443], matcher: quic },
];

fn byte(p: &[u8], at: usize) -> Option<u8> {
    p.get(at).copied()
}

fn be16(p: &[u8], at: usize) -> Option<u16> {
    p.get(at..)?.first_chunk::<2>().map(|c| u16::from_be_bytes(*c))
}

fn le16(p: &[u8], at: usize) -> Option<u16> {
    p.get(at..)?.first_chunk::<2>().map(|c| u16::from_le_bytes(*c))
}

fn be24(p: &[u8], at: usize) -> Option<u32> {
    let [a, b, c] = *p.get(at..)?.first_chunk::<3>()?;
    Some(u32::from_be_bytes([0, a, b, c]))
}

fn be32(p: &[u8], at: usize) -> Option<u32> {
    p.get(at..)?.first_chunk::<4>().map(|c| u32::from_be_bytes(*c))
}

// ---------------------------------------------------------------- TLS

/// TLSPlaintext/TLSCiphertext maximum fragment: 2^14 + 2048 (RFC 5246 §6.2.3).
const TLS_MAX_RECORD_LEN: u16 = 16_384 + 2_048;

/// RFC 8446 §5.1 / RFC 5246 §6.2.1 record header; RFC 8446 §4.1.2 ClientHello.
pub(crate) fn tls(p: &[u8]) -> Option<Hit> {
    let content_type = byte(p, 0)?;
    if !(20..=23).contains(&content_type) {
        return None;
    }
    let version = be16(p, 1)?;
    if !(0x0300..=0x0304).contains(&version) {
        return None;
    }
    let length = be16(p, 3)?;
    if length == 0 || length > TLS_MAX_RECORD_LEN {
        return None;
    }
    match content_type {
        // change_cipher_spec: one-octet body, value 1.
        20 => {
            if length != 1 || byte(p, 5).is_some_and(|b| b != 1) {
                return None;
            }
        }
        // alert: two octets, level warning(1) or fatal(2).
        21 => {
            if length != 2 || byte(p, 5).is_some_and(|b| b != 1 && b != 2) {
                return None;
            }
        }
        // handshake: check for a ClientHello.
        22 => {
            if byte(p, 5) == Some(1) {
                if let (Some(hs_len), Some(legacy_version)) = (be24(p, 6), be16(p, 9)) {
                    // Smallest ClientHello body: version(2) + random(32) +
                    // session_id(1) + suites(2+2) + compression(1+1) = 41;
                    // 38 is a conservative floor.
                    if hs_len >= 38 && (0x0300..=0x0303).contains(&legacy_version) {
                        return hit(
                            Confidence::High,
                            "TLS record (RFC 8446 §5.1) + ClientHello (§4.1.2)",
                            0,
                            11,
                            Some(u32::from(legacy_version)),
                        );
                    }
                    return None;
                }
            }
        }
        _ => {}
    }
    hit(
        Confidence::Medium,
        "TLS record header (RFC 8446 §5.1, RFC 5246 §6.2.1)",
        0,
        5,
        Some(u32::from(version)),
    )
}

// ---------------------------------------------------------------- SSH

/// RFC 4253 §4.2: an identification line is at most 255 bytes including CR LF.
const SSH_MAX_SOFTWARE_LEN: usize = 253;

/// RFC 4253 §4.2 identification string at offset 0.
pub(crate) fn ssh(p: &[u8]) -> Option<Hit> {
    let (prefix_len, value) = if p.starts_with(b"SSH-2.0-") {
        (8, 200)
    } else if p.starts_with(b"SSH-1.99-") {
        (9, 199)
    } else {
        return None;
    };
    let rest = p.get(prefix_len..)?;
    // softwareversion: printable US-ASCII, no whitespace, no '-'.
    let software_len = rest
        .iter()
        .take(SSH_MAX_SOFTWARE_LEN)
        .take_while(|&&b| (0x21..=0x7E).contains(&b) && b != b'-')
        .count();
    if software_len > 0 {
        hit(
            Confidence::Certain,
            "SSH identification string (RFC 4253 §4.2)",
            0,
            prefix_len + software_len,
            Some(value),
        )
    } else if rest.is_empty() {
        hit(
            Confidence::High,
            "SSH identification prefix, truncated (RFC 4253 §4.2)",
            0,
            prefix_len,
            Some(value),
        )
    } else {
        None
    }
}

// ---------------------------------------------------------------- HTTP/1

const HTTP_METHODS: [&[u8]; 9] = [
    b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"PATCH", b"CONNECT", b"TRACE",
];

/// Bound on the request-target scan.
const HTTP_MAX_TARGET_LEN: usize = 2048;

/// RFC 9112 §3 request-line or §4 status-line.
pub(crate) fn http1(p: &[u8]) -> Option<Hit> {
    http1_response(p).or_else(|| http1_request(p))
}

fn http1_request(p: &[u8]) -> Option<Hit> {
    let mut method_len = None;
    for method in HTTP_METHODS {
        if p.starts_with(method) && byte(p, method.len()) == Some(b' ') {
            method_len = Some(method.len());
            break;
        }
    }
    let target_start = method_len? + 1;
    let after_method = p.get(target_start..)?;
    let target_len = after_method
        .iter()
        .take(HTTP_MAX_TARGET_LEN)
        .take_while(|&&b| (0x21..=0x7E).contains(&b))
        .count();
    if target_len == 0 {
        return None;
    }
    let rest = after_method.get(target_len..)?;
    if !rest.starts_with(b" HTTP/1.") {
        return None;
    }
    let minor = byte(rest, 8)?;
    if !minor.is_ascii_digit() {
        return None;
    }
    hit(
        Confidence::High,
        "HTTP/1 request-line (RFC 9112 §3)",
        0,
        target_start + target_len + 9,
        Some(u32::from(minor - b'0')),
    )
}

fn http1_response(p: &[u8]) -> Option<Hit> {
    let minor: u32 = if p.starts_with(b"HTTP/1.1 ") {
        1
    } else if p.starts_with(b"HTTP/1.0 ") {
        0
    } else {
        return None;
    };
    let status = p.get(9..).unwrap_or(&[]);
    let digit_ok = |index: usize, b: u8| {
        if index == 0 {
            (b'1'..=b'5').contains(&b)
        } else {
            b.is_ascii_digit()
        }
    };
    let available = status.len().min(3);
    for (index, &b) in status.iter().take(3).enumerate() {
        if !digit_ok(index, b) {
            return None;
        }
    }
    if available == 3 {
        hit(
            Confidence::High,
            "HTTP/1 status-line (RFC 9112 §4)",
            0,
            12,
            Some(minor),
        )
    } else {
        hit(
            Confidence::Medium,
            "HTTP/1 status-line prefix, truncated (RFC 9112 §4)",
            0,
            9 + available,
            Some(minor),
        )
    }
}

// ---------------------------------------------------------------- HTTP/2

/// RFC 9113 §3.4 client connection preface.
pub(crate) const HTTP2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub(crate) fn http2(p: &[u8]) -> Option<Hit> {
    if p.len() >= HTTP2_PREFACE.len() {
        if p.starts_with(HTTP2_PREFACE) {
            return hit(
                Confidence::Certain,
                "HTTP/2 connection preface (RFC 9113 §3.4)",
                0,
                HTTP2_PREFACE.len(),
                None,
            );
        }
        return None;
    }
    // "PRI * HTTP/2.0" is 14 bytes: a shorter prefix is too generic.
    if p.len() >= 14 && HTTP2_PREFACE.starts_with(p) {
        return hit(
            Confidence::High,
            "HTTP/2 connection preface prefix, truncated (RFC 9113 §3.4)",
            0,
            p.len(),
            None,
        );
    }
    None
}

// ---------------------------------------------------------------- DNS

const DNS_MAX_COUNT: u16 = 64;
const DNS_MAX_NAME_LEN: usize = 255;

/// RFC 1035 §4.1 header and first question, plausibility only.
pub(crate) fn dns(p: &[u8]) -> Option<Hit> {
    let flags = be16(p, 2)?;
    let qdcount = be16(p, 4)?;
    let ancount = be16(p, 6)?;
    let nscount = be16(p, 8)?;
    let arcount = be16(p, 10)?;
    let is_response = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 0x0F;
    let z = flags & 0x0040;
    let rcode = flags & 0x000F;

    if qdcount != 1 || z != 0 || !matches!(opcode, 0 | 2 | 4 | 5) {
        return None;
    }
    if ancount > DNS_MAX_COUNT || nscount > DNS_MAX_COUNT || arcount > DNS_MAX_COUNT {
        return None;
    }
    if !is_response {
        if rcode != 0 {
            return None;
        }
        if opcode == 0 && (ancount != 0 || nscount != 0 || arcount > 2) {
            return None;
        }
    }

    // First question name: uncompressed labels (a pointer cannot point
    // anywhere meaningful this early in the message).
    let mut pos: usize = 12;
    let mut name_len: usize = 0;
    loop {
        let label_len = usize::from(byte(p, pos)?);
        pos = pos.checked_add(1)?;
        if label_len == 0 {
            break;
        }
        if label_len > 63 {
            return None;
        }
        name_len = name_len.checked_add(label_len + 1)?;
        if name_len > DNS_MAX_NAME_LEN {
            return None;
        }
        let end = pos.checked_add(label_len)?;
        if end > p.len() {
            return None;
        }
        pos = end;
    }
    let qtype = be16(p, pos)?;
    let qclass = be16(p, pos.checked_add(2)?)?;
    if qtype == 0 {
        return None;
    }
    // Low 15 bits: class (top bit is the mDNS unicast-response bit, RFC 6762 §5.4).
    if !matches!(qclass & 0x7FFF, 1 | 3 | 4 | 255) {
        return None;
    }
    hit(
        Confidence::Medium,
        "DNS header + question plausibility (RFC 1035 §4.1)",
        0,
        pos.checked_add(4)?,
        Some(u32::from(qtype)),
    )
}

// ---------------------------------------------------------------- MQTT

const MQTT_NAME: &[u8] = b"MQTT";
const MQISDP_NAME: &[u8] = b"MQIsdp";

/// MQTT 3.1.1 §3.1 / MQTT 5.0 §3.1 CONNECT (MQTT 3.1 uses "MQIsdp", level 3).
pub(crate) fn mqtt(p: &[u8]) -> Option<Hit> {
    // Fixed header: type 1, reserved flags 0000.
    if byte(p, 0)? != 0x10 {
        return None;
    }
    // Remaining Length: variable byte integer, 1..=4 bytes (MQTT 3.1.1 §2.2.3).
    let mut remaining: u32 = 0;
    let mut multiplier: u32 = 1;
    let mut index: usize = 1;
    loop {
        let b = byte(p, index)?;
        remaining = remaining.saturating_add(u32::from(b & 0x7F).saturating_mul(multiplier));
        index += 1;
        if b & 0x80 == 0 {
            break;
        }
        if index > 4 {
            return None;
        }
        multiplier = multiplier.saturating_mul(128);
    }
    if remaining < 10 {
        return None;
    }
    let name_len = be16(p, index)?;
    let name_start = index + 2;
    let (name, min_level, max_level) = match name_len {
        4 => (MQTT_NAME, 4u8, 5u8),
        6 => (MQISDP_NAME, 3u8, 3u8),
        _ => return None,
    };
    let name_end = name_start + name.len();
    if p.get(name_start..name_end)? != name {
        return None;
    }
    let level = byte(p, name_end)?;
    if !(min_level..=max_level).contains(&level) {
        return None;
    }
    let flags = byte(p, name_end + 1)?;
    // Reserved bit 0 must be zero.
    if flags & 0x01 != 0 {
        return None;
    }
    let will = flags & 0x04 != 0;
    let will_qos = (flags >> 3) & 0x03;
    let will_retain = flags & 0x20 != 0;
    if will_qos == 3 || (!will && (will_qos != 0 || will_retain)) {
        return None;
    }
    hit(
        Confidence::High,
        "MQTT CONNECT (MQTT 3.1.1 §3.1 / 5.0 §3.1)",
        0,
        name_end + 2,
        Some(u32::from(level)),
    )
}

// ---------------------------------------------------------------- Modbus/TCP

/// Public function codes (Modbus Application Protocol V1.1b3 §5/§6).
const MODBUS_PUBLIC_FUNCTIONS: [u8; 19] = [
    1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 15, 16, 17, 20, 21, 22, 23, 24, 43,
];

/// MBAP header (Modbus Messaging on TCP/IP Implementation Guide V1.0b §3.1.3).
pub(crate) fn modbus_tcp(p: &[u8]) -> Option<Hit> {
    let protocol_id = be16(p, 2)?;
    let length = be16(p, 4)?;
    let function = byte(p, 7)?;
    if protocol_id != 0 {
        return None;
    }
    // Length counts unit id + PDU; max PDU 253 bytes.
    if !(2..=254).contains(&length) {
        return None;
    }
    let base = function & 0x7F;
    if !MODBUS_PUBLIC_FUNCTIONS.contains(&base) {
        return None;
    }
    // Exception response: unit id + function + exception code.
    if function & 0x80 != 0 && length != 3 {
        return None;
    }
    hit(
        Confidence::Medium,
        "Modbus/TCP MBAP header + public function code",
        0,
        8,
        Some(u32::from(function)),
    )
}

// ---------------------------------------------------------------- CoAP

/// RFC 7252 §3 message format.
pub(crate) fn coap(p: &[u8]) -> Option<Hit> {
    let first = byte(p, 0)?;
    let code = byte(p, 1)?;
    be16(p, 2)?; // Message ID present.
    if first >> 6 != 1 {
        return None;
    }
    let token_len = usize::from(first & 0x0F);
    // TKL 9..=15 are reserved (message format error).
    if token_len > 8 {
        return None;
    }
    let class = code >> 5;
    let detail = code & 0x1F;
    match class {
        // 0.00 Empty, 0.01..0.04 (RFC 7252), 0.05..0.07 FETCH/PATCH/iPATCH (RFC 8132).
        0 if detail <= 7 => {}
        2 | 4 | 5 => {}
        _ => return None,
    }
    if code == 0 && (token_len != 0 || p.len() != 4) {
        // Empty message is exactly the 4-byte header (RFC 7252 §4.1).
        return None;
    }
    let header_end = 4 + token_len;
    if p.len() < header_end {
        return None;
    }
    if let Some(next) = byte(p, header_end) {
        // Option nibble 15 is reserved unless the whole byte is the payload marker.
        if next != 0xFF && (next >> 4 == 15 || next & 0x0F == 15) {
            return None;
        }
    }
    hit(
        Confidence::Low,
        "CoAP header version 1 (RFC 7252 §3)",
        0,
        header_end,
        Some(u32::from(code)),
    )
}

// ---------------------------------------------------------------- NTP

/// RFC 5905 §7.3 packet header.
pub(crate) fn ntp(p: &[u8]) -> Option<Hit> {
    if p.len() < 48 {
        return None;
    }
    let first = byte(p, 0)?;
    let version = (first >> 3) & 0x07;
    let mode = first & 0x07;
    if !(version == 3 || version == 4) || !(1..=5).contains(&mode) {
        return None;
    }
    if byte(p, 1)? > 16 {
        return None;
    }
    hit(
        Confidence::Low,
        "NTP header version 3/4, mode 1-5 (RFC 5905 §7.3)",
        0,
        48,
        Some(u32::from(version)),
    )
}

// ---------------------------------------------------------------- SSDP

/// UPnP Device Architecture 2.0 §1 discovery request lines.
pub(crate) fn ssdp(p: &[u8]) -> Option<Hit> {
    const LINES: [&[u8]; 2] = [b"M-SEARCH * HTTP/1.1\r\n", b"NOTIFY * HTTP/1.1\r\n"];
    for line in LINES {
        if p.starts_with(line) {
            return hit(
                Confidence::High,
                "SSDP request line (UPnP Device Architecture 2.0 §1)",
                0,
                line.len(),
                None,
            );
        }
    }
    None
}

// ---------------------------------------------------------------- SMB2

/// MS-SMB2 §2.1 Direct TCP transport header + §2.2.1 SMB2 header.
pub(crate) fn smb2(p: &[u8]) -> Option<Hit> {
    if byte(p, 0)? != 0 {
        return None;
    }
    if be24(p, 1)? < 64 {
        return None;
    }
    if p.get(4..8)? != [0xFE, b'S', b'M', b'B'] {
        return None;
    }
    // SMB2 header (from offset 4): ProtocolId(4) StructureSize(2)
    // CreditCharge(2) Status/ChannelSequence(4) Command(2).
    if le16(p, 8)? != 64 {
        return None;
    }
    let command = le16(p, 16)?;
    if command > 0x0012 {
        return None;
    }
    hit(
        Confidence::High,
        "SMB2 header after Direct TCP framing (MS-SMB2 §2.1, §2.2.1)",
        0,
        18,
        Some(u32::from(command)),
    )
}

// ---------------------------------------------------------------- RDP

const RDP_COOKIE: &[u8] = b"Cookie: mstshash=";

/// RFC 1006 §6 TPKT + X.224 CR/CC; RDP markers per MS-RDPBCGR §2.2.1.1/§2.2.1.2.
pub(crate) fn rdp(p: &[u8]) -> Option<Hit> {
    if byte(p, 0)? != 3 || byte(p, 1)? != 0 {
        return None;
    }
    let tpkt_len = usize::from(be16(p, 2)?);
    // TPKT header (4) + X.224 CR/CC fixed part (7).
    if tpkt_len < 11 {
        return None;
    }
    let length_indicator = usize::from(byte(p, 4)?);
    if length_indicator + 5 != tpkt_len {
        return None;
    }
    let code = byte(p, 5)?;
    let is_request = code == 0xE0;
    if !is_request && code != 0xD0 {
        return None;
    }
    if is_request && be16(p, 6)? != 0 {
        return None;
    }
    // Class/options octet: class 0 in the upper nibble.
    if byte(p, 10)? >> 4 != 0 {
        return None;
    }
    let value = Some(u32::from(code));
    if p.get(11..)?.starts_with(RDP_COOKIE) {
        return hit(
            Confidence::High,
            "TPKT + X.224 CR with RDP cookie (MS-RDPBCGR §2.2.1.1)",
            0,
            11 + RDP_COOKIE.len(),
            value,
        );
    }
    // RDP_NEG_REQ (type 1) / RDP_NEG_RSP (2) / RDP_NEG_FAILURE (3): the last
    // 8 bytes of the TPDU, length field 0x0008 little-endian.
    if tpkt_len >= 19 {
        if let Some(neg) = p.get(tpkt_len - 8..tpkt_len) {
            let expected_type_ok = if is_request {
                neg.first() == Some(&1)
            } else {
                matches!(neg.first(), Some(&2) | Some(&3))
            };
            if expected_type_ok && neg.get(2..4) == Some(&[0x08, 0x00][..]) {
                return hit(
                    Confidence::High,
                    "TPKT + X.224 with RDP negotiation structure (MS-RDPBCGR §2.2.1.1)",
                    0,
                    tpkt_len,
                    value,
                );
            }
        }
    }
    hit(
        Confidence::Low,
        "TPKT + X.224 CR/CC only (RFC 1006 §6); also used by other ISO transport users",
        0,
        11,
        value,
    )
}

// ---------------------------------------------------------------- DHCP

/// RFC 2131 §2 fixed fields + RFC 2132 §2 magic cookie at offset 236.
pub(crate) fn dhcp(p: &[u8]) -> Option<Hit> {
    let op = byte(p, 0)?;
    if op != 1 && op != 2 {
        return None;
    }
    if byte(p, 1)? == 0 || byte(p, 2)? > 16 || byte(p, 3)? > 16 {
        return None;
    }
    if p.get(236..240)? != [99, 130, 83, 99] {
        return None;
    }
    hit(
        Confidence::High,
        "BOOTP header + DHCP magic cookie (RFC 2131 §2, RFC 2132 §2)",
        0,
        240,
        Some(u32::from(op)),
    )
}

// ---------------------------------------------------------------- STUN

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;

/// RFC 8489 §5 message header.
pub(crate) fn stun(p: &[u8]) -> Option<Hit> {
    let message_type = be16(p, 0)?;
    if message_type & 0xC000 != 0 {
        return None;
    }
    if be16(p, 2)? % 4 != 0 {
        return None;
    }
    if be32(p, 4)? != STUN_MAGIC_COOKIE {
        return None;
    }
    if p.len() < 20 {
        return None;
    }
    hit(
        Confidence::High,
        "STUN header with magic cookie (RFC 8489 §5)",
        0,
        20,
        Some(u32::from(message_type)),
    )
}

// ---------------------------------------------------------------- QUIC

/// RFC 9000 §17.2 long header, version 1 only.
pub(crate) fn quic(p: &[u8]) -> Option<Hit> {
    let first = byte(p, 0)?;
    // Header Form (0x80) and Fixed Bit (0x40) set.
    if first & 0xC0 != 0xC0 {
        return None;
    }
    if be32(p, 1)? != 0x0000_0001 {
        return None;
    }
    let dcid_len = usize::from(byte(p, 5)?);
    if dcid_len > 20 {
        return None;
    }
    let scid_len_at = 6 + dcid_len;
    let scid_len = usize::from(byte(p, scid_len_at)?);
    if scid_len > 20 {
        return None;
    }
    hit(
        Confidence::Medium,
        "QUIC v1 long header (RFC 9000 §17.2)",
        0,
        scid_len_at + 1,
        Some(1),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_follows_protocol_order() {
        for (entry, protocol) in TABLE.iter().zip(Protocol::ALL) {
            assert_eq!(entry.protocol, protocol);
            assert!(entry.tcp || entry.udp);
        }
    }

    #[test]
    fn helpers_are_bounded() {
        assert_eq!(be16(&[1], 0), None);
        assert_eq!(be16(&[1, 2], 1), None);
        assert_eq!(be16(&[1, 2], 5), None);
        assert_eq!(be24(&[1, 2, 3], 0), Some(0x0001_0203));
        assert_eq!(be32(&[1, 2, 3], 0), None);
        assert_eq!(le16(&[0x40, 0x00], 0), Some(64));
    }

    #[test]
    fn every_matcher_rejects_empty_and_short_input() {
        for entry in &TABLE {
            assert_eq!((entry.matcher)(&[]), None, "{:?}", entry.protocol);
            assert_eq!((entry.matcher)(&[0x00]), None, "{:?}", entry.protocol);
        }
    }

    #[test]
    fn tls_change_cipher_spec_and_alert() {
        assert!(tls(&[20, 3, 3, 0, 1, 1]).is_some());
        assert_eq!(tls(&[20, 3, 3, 0, 1, 2]), None);
        assert_eq!(tls(&[20, 3, 3, 0, 2, 1]), None);
        assert!(tls(&[21, 3, 3, 0, 2, 2, 40]).is_some());
        assert_eq!(tls(&[21, 3, 3, 0, 2, 3, 40]), None);
    }

    #[test]
    fn tls_length_bounds() {
        // 18432 = 0x4800 is the maximum; 0x4801 is rejected; 0 is rejected.
        assert!(tls(&[23, 3, 3, 0x48, 0x00]).is_some());
        assert_eq!(tls(&[23, 3, 3, 0x48, 0x01]), None);
        assert_eq!(tls(&[23, 3, 3, 0x00, 0x00]), None);
        assert_eq!(tls(&[23, 3, 5, 0x00, 0x10]), None);
        assert_eq!(tls(&[24, 3, 3, 0x00, 0x10]), None);
    }

    #[test]
    fn http_status_truncated_and_invalid() {
        assert_eq!(
            http1(b"HTTP/1.1 2").map(|h| h.confidence),
            Some(Confidence::Medium)
        );
        assert_eq!(http1(b"HTTP/1.1 600 X"), None);
        assert_eq!(http1(b"HTTP/1.1 20x"), None);
    }

    #[test]
    fn http_request_needs_version() {
        assert_eq!(http1(b"GET / HTTP/2.0\r\n"), None);
        assert_eq!(http1(b"GET  / HTTP/1.1\r\n"), None);
        assert_eq!(http1(b"GET /"), None);
        assert_eq!(http1(b"get / HTTP/1.1\r\n"), None);
    }

    #[test]
    fn mqtt_remaining_length_limits() {
        // Five continuation bytes are invalid.
        assert_eq!(mqtt(&[0x10, 0x80, 0x80, 0x80, 0x80, 0x01]), None);
        // Remaining length below the variable-header minimum.
        assert_eq!(mqtt(&[0x10, 0x05, 0x00, 0x04, b'M', b'Q', b'T', b'T', 4, 2]), None);
    }

    #[test]
    fn quic_connection_id_limits() {
        let mut packet = [0u8; 8];
        packet[0] = 0xC0;
        packet[4] = 1;
        packet[5] = 21;
        assert_eq!(quic(&packet), None);
        packet[5] = 0;
        packet[6] = 21;
        assert_eq!(quic(&packet), None);
        packet[6] = 0;
        assert!(quic(&packet).is_some());
    }
}
