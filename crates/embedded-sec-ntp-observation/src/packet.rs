//! NTP packet decoding: the 48-octet header of modes 0–5 (RFC 5905 §7.3),
//! extension fields and MAC presence (RFC 5905 §7.5, RFC 7822), the mode 6
//! control header (RFC 9327) and the mode 7 private header (ntpd-specific,
//! described from public advisories; no ntpd code consulted).

use core::fmt;

use crate::error::Error;
use crate::time::{ShortFormat, Timestamp};

/// Length of the NTP header for modes 0–5.
pub const HEADER_LEN: usize = 48;
/// Length of the mode 6 control header.
pub const CONTROL_HEADER_LEN: usize = 12;
/// Length of the mode 7 private header.
pub const PRIVATE_HEADER_LEN: usize = 8;
/// Maximum extension fields walked before the trailer is declared malformed.
pub const MAX_EXTENSION_FIELDS: usize = 16;
/// Longest legacy MAC: 4-octet key identifier + 20-octet SHA-1 digest.
pub const MAX_MAC_LEN: usize = 24;
/// Minimum extension field length (RFC 7822 §3).
pub const MIN_EXTENSION_FIELD_LEN: usize = 16;

fn be_u16(b: [u8; 2]) -> u16 {
    u16::from_be_bytes(b)
}

/// Leap indicator (2 bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LeapIndicator {
    /// 0: no warning.
    NoWarning,
    /// 1: last minute of the day has 61 seconds.
    AddSecond,
    /// 2: last minute of the day has 59 seconds.
    DeleteSecond,
    /// 3: clock unsynchronized.
    Unsynchronized,
}

impl LeapIndicator {
    /// Decodes the two most significant bits of the first octet.
    pub fn from_first_octet(b: u8) -> Self {
        match b >> 6 {
            0 => Self::NoWarning,
            1 => Self::AddSecond,
            2 => Self::DeleteSecond,
            _ => Self::Unsynchronized,
        }
    }
}

/// Association mode (3 bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// 0: reserved.
    Reserved,
    /// 1: symmetric active.
    SymmetricActive,
    /// 2: symmetric passive.
    SymmetricPassive,
    /// 3: client.
    Client,
    /// 4: server.
    Server,
    /// 5: broadcast.
    Broadcast,
    /// 6: NTP control message.
    Control,
    /// 7: reserved for private use.
    Private,
}

impl Mode {
    /// Decodes the three least significant bits of the first octet.
    pub fn from_first_octet(b: u8) -> Self {
        match b & 0x07 {
            0 => Self::Reserved,
            1 => Self::SymmetricActive,
            2 => Self::SymmetricPassive,
            3 => Self::Client,
            4 => Self::Server,
            5 => Self::Broadcast,
            6 => Self::Control,
            _ => Self::Private,
        }
    }

    /// Wire value 0..=7.
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Reserved => 0,
            Self::SymmetricActive => 1,
            Self::SymmetricPassive => 2,
            Self::Client => 3,
            Self::Server => 4,
            Self::Broadcast => 5,
            Self::Control => 6,
            Self::Private => 7,
        }
    }

    /// Modes whose packets carry the sender's clock state (1, 2, 4, 5).
    pub fn is_server_like(self) -> bool {
        matches!(
            self,
            Self::SymmetricActive | Self::SymmetricPassive | Self::Server | Self::Broadcast
        )
    }
}

/// Kiss-o'-Death codes (RFC 5905 §7.4 Figure 13; `NTSN` from RFC 8915 §5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KissCode {
    /// Association belongs to a unicast server.
    Acst,
    /// Server authentication failed.
    Auth,
    /// Autokey sequence failed.
    Auto,
    /// Association belongs to a broadcast server.
    Bcst,
    /// Cryptographic authentication or identification failed.
    Cryp,
    /// Access denied by remote server.
    Deny,
    /// Lost peer in symmetric mode.
    Drop,
    /// Access denied due to local policy.
    Rstr,
    /// Association not yet synchronized for the first time.
    Init,
    /// Association belongs to a dynamically discovered server.
    Mcst,
    /// No key found.
    Nkey,
    /// NTS negative acknowledgement.
    Ntsn,
    /// Rate exceeded; the client must reduce its polling rate.
    Rate,
    /// Alteration of association from a remote host running ntpdc.
    Rmot,
    /// A step change in system time has occurred.
    Step,
    /// Any other ASCII code.
    Other([u8; 4]),
}

impl KissCode {
    /// Maps a reference identifier.
    pub fn from_ref_id(id: [u8; 4]) -> Self {
        match &id {
            b"ACST" => Self::Acst,
            b"AUTH" => Self::Auth,
            b"AUTO" => Self::Auto,
            b"BCST" => Self::Bcst,
            b"CRYP" => Self::Cryp,
            b"DENY" => Self::Deny,
            b"DROP" => Self::Drop,
            b"RSTR" => Self::Rstr,
            b"INIT" => Self::Init,
            b"MCST" => Self::Mcst,
            b"NKEY" => Self::Nkey,
            b"NTSN" => Self::Ntsn,
            b"RATE" => Self::Rate,
            b"RMOT" => Self::Rmot,
            b"STEP" => Self::Step,
            _ => Self::Other(id),
        }
    }

    /// Codes that tell the client to stop or slow down (RFC 5905 §7.4).
    pub fn is_access_control(self) -> bool {
        matches!(self, Self::Deny | Self::Rstr | Self::Rate)
    }
}

/// `true` if `id` looks like a kiss code: first octet a printable ASCII
/// character, all octets printable ASCII or trailing NUL padding.
fn is_ascii_code(id: [u8; 4]) -> bool {
    let mut seen_nul = false;
    for (i, &b) in id.iter().enumerate() {
        if b == 0 {
            if i == 0 {
                return false;
            }
            seen_nul = true;
        } else if seen_nul || !b.is_ascii_graphic() {
            return false;
        }
    }
    true
}

/// What follows the 48-octet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MacKind {
    /// Nothing after the extension fields.
    None,
    /// Four zero octets: crypto-NAK (RFC 5905 §7.4 / §9.2, paraphrased).
    CryptoNak,
    /// Key identifier plus digest of `digest_len` octets (16 or 20). Not verified.
    Mac {
        /// Key identifier.
        key_id: u32,
        /// Digest length.
        digest_len: u8,
    },
    /// Trailer could not be classified.
    Malformed,
}

/// Summary of extension fields and MAC (presence by length only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct TrailerSummary {
    /// Octets after the header.
    pub len: usize,
    /// Well-formed extension fields walked.
    pub extension_fields: u8,
    /// What follows the extension fields.
    pub mac: MacKind,
}

impl TrailerSummary {
    /// `true` if the trailer did not follow RFC 7822 framing.
    pub fn is_malformed(&self) -> bool {
        self.mac == MacKind::Malformed
    }
}

/// One extension field. `Debug` shows only type and length (fields such as
/// NTS cookies are opaque secrets of the client).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExtensionField<'a> {
    /// Field type.
    pub field_type: u16,
    /// Value (after the 4-octet type/length header, including padding).
    pub value: &'a [u8],
}

impl fmt::Debug for ExtensionField<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtensionField")
            .field("field_type", &self.field_type)
            .field("value_len", &self.value.len())
            .finish()
    }
}

/// Splits one extension field off `rest` (RFC 7822 §3: length includes the
/// 4-octet header, is a multiple of 4 and at least 16).
fn split_extension_field(rest: &[u8]) -> Option<(ExtensionField<'_>, &[u8])> {
    let [t0, t1, l0, l1] = *rest.first_chunk::<4>()?;
    let len = usize::from(be_u16([l0, l1]));
    if len < MIN_EXTENSION_FIELD_LEN || len % 4 != 0 {
        return None;
    }
    let field = rest.get(..len)?;
    let next = rest.get(len..)?;
    Some((
        ExtensionField {
            field_type: be_u16([t0, t1]),
            value: field.get(4..)?,
        },
        next,
    ))
}

/// Iterator over extension fields. Walks only while more than
/// [`MAX_MAC_LEN`] octets remain (shorter remainders are a MAC), stops at
/// the first malformed field and after [`MAX_EXTENSION_FIELDS`].
#[derive(Clone)]
pub struct ExtensionFields<'a> {
    rest: &'a [u8],
    walked: usize,
}

impl<'a> Iterator for ExtensionFields<'a> {
    type Item = ExtensionField<'a>;

    fn next(&mut self) -> Option<ExtensionField<'a>> {
        if self.rest.len() <= MAX_MAC_LEN || self.walked >= MAX_EXTENSION_FIELDS {
            return None;
        }
        match split_extension_field(self.rest) {
            Some((field, next)) => {
                self.rest = next;
                self.walked += 1;
                Some(field)
            }
            None => {
                self.rest = &[];
                None
            }
        }
    }
}

/// Decoded header of an NTP time packet (modes 0–5).
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TimePacket<'a> {
    /// Leap indicator.
    pub leap: LeapIndicator,
    /// Version number (3 bits).
    pub version: u8,
    /// Mode.
    pub mode: Mode,
    /// Stratum (0 = unspecified/KoD, 1 primary, 2–15 secondary, 16 unsynchronized).
    pub stratum: u8,
    /// Poll exponent (log2 seconds).
    pub poll: i8,
    /// Precision exponent (log2 seconds).
    pub precision: i8,
    /// Root delay (16.16).
    pub root_delay: ShortFormat,
    /// Root dispersion (16.16).
    pub root_dispersion: ShortFormat,
    /// Reference identifier (kiss code, refclock id, IPv4 or address hash).
    pub reference_id: [u8; 4],
    /// Reference timestamp.
    pub reference_ts: Timestamp,
    /// Origin timestamp (T1 echoed by a server).
    pub origin_ts: Timestamp,
    /// Receive timestamp (T2).
    pub receive_ts: Timestamp,
    /// Transmit timestamp (T3).
    pub transmit_ts: Timestamp,
    trailer: &'a [u8],
}

impl<'a> TimePacket<'a> {
    /// Octets after the 48-octet header.
    pub fn trailer(&self) -> &'a [u8] {
        self.trailer
    }

    /// Extension fields (bounded walk).
    pub fn extension_fields(&self) -> ExtensionFields<'a> {
        ExtensionFields {
            rest: self.trailer,
            walked: 0,
        }
    }

    /// Classifies the trailer by length (RFC 7822 §7 heuristic): extension
    /// fields while more than 24 octets remain, then nothing, a crypto-NAK
    /// (4 zero octets) or a legacy MAC (20 or 24 octets). Nothing is verified.
    pub fn trailer_summary(&self) -> TrailerSummary {
        let mut rest = self.trailer;
        let mut count = 0u8;
        while rest.len() > MAX_MAC_LEN {
            if usize::from(count) >= MAX_EXTENSION_FIELDS {
                return self.summary(count, MacKind::Malformed);
            }
            match split_extension_field(rest) {
                Some((_, next)) => {
                    rest = next;
                    count += 1;
                }
                None => return self.summary(count, MacKind::Malformed),
            }
        }
        let mac = match rest.len() {
            0 => MacKind::None,
            4 if rest == [0u8; 4] => MacKind::CryptoNak,
            20 | 24 => match rest.first_chunk::<4>() {
                Some(k) => MacKind::Mac {
                    key_id: u32::from_be_bytes(*k),
                    digest_len: if rest.len() == 20 { 16 } else { 20 },
                },
                None => MacKind::Malformed,
            },
            _ => MacKind::Malformed,
        };
        self.summary(count, mac)
    }

    fn summary(&self, extension_fields: u8, mac: MacKind) -> TrailerSummary {
        TrailerSummary {
            len: self.trailer.len(),
            extension_fields,
            mac,
        }
    }

    /// The kiss code if this is a Kiss-o'-Death packet: stratum 0 and an
    /// ASCII reference identifier (RFC 5905 §7.4).
    pub fn kiss_code(&self) -> Option<KissCode> {
        if self.stratum == 0 && is_ascii_code(self.reference_id) {
            Some(KissCode::from_ref_id(self.reference_id))
        } else {
            None
        }
    }
}

impl fmt::Debug for TimePacket<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TimePacket")
            .field("leap", &self.leap)
            .field("version", &self.version)
            .field("mode", &self.mode)
            .field("stratum", &self.stratum)
            .field("poll", &self.poll)
            .field("precision", &self.precision)
            .field("root_delay", &self.root_delay)
            .field("root_dispersion", &self.root_dispersion)
            .field("reference_id", &self.reference_id)
            .field("origin_ts", &self.origin_ts)
            .field("receive_ts", &self.receive_ts)
            .field("transmit_ts", &self.transmit_ts)
            .field("trailer_len", &self.trailer.len())
            .finish_non_exhaustive()
    }
}

/// Mode 6 control message header (RFC 9327 §2, paraphrased).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ControlHeader {
    /// Version number.
    pub version: u8,
    /// R bit: response.
    pub response: bool,
    /// E bit: error.
    pub error: bool,
    /// M bit: more fragments follow.
    pub more: bool,
    /// Opcode (5 bits).
    pub opcode: u8,
    /// Sequence number.
    pub sequence: u16,
    /// Status word.
    pub status: u16,
    /// Association identifier.
    pub association_id: u16,
    /// Data offset.
    pub offset: u16,
    /// Data count.
    pub count: u16,
    /// Octets after the 12-octet header.
    pub payload_len: usize,
}

impl ControlHeader {
    /// Opcodes that change server state (RFC 9327 §2 Table 1, paraphrased;
    /// 1–7 also in RFC 1305 Appendix B): 3 write variables, 5 write clock
    /// variables, 6 set trap address/port, 8 runtime configuration,
    /// 9 export configuration to file and 31 unset trap address/port.
    pub fn is_write_like(&self) -> bool {
        matches!(self.opcode, 3 | 5 | 6 | 8 | 9 | 31)
    }
}

/// Mode 7 private (ntpd "ntpdc") header. Not standardized; layout from
/// public descriptions of the protocol and CVE-2013-5211 advisories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct PrivateHeader {
    /// R bit: response.
    pub response: bool,
    /// M bit: more.
    pub more: bool,
    /// Version number.
    pub version: u8,
    /// A bit: authenticated.
    pub authenticated: bool,
    /// Sequence (7 bits).
    pub sequence: u8,
    /// Implementation number (e.g. 3 for the ntpd "XNTPD" implementation).
    pub implementation: u8,
    /// Request code.
    pub request_code: u8,
    /// Error code (4 bits).
    pub error: u8,
    /// Number of data items (12 bits).
    pub item_count: u16,
    /// Size of each data item (12 bits).
    pub item_size: u16,
    /// Octets after the 8-octet header.
    pub payload_len: usize,
}

impl PrivateHeader {
    /// `MON_GETLIST` (20) or `MON_GETLIST_1` (42): the "monlist" request
    /// that returns recent client addresses and is a known amplification
    /// vector (CVE-2013-5211). Observation only.
    pub fn is_monlist(&self) -> bool {
        matches!(self.request_code, 20 | 42)
    }
}

/// A decoded NTP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtpMessage<'a> {
    /// Modes 0–5.
    Time(TimePacket<'a>),
    /// Mode 6.
    Control(ControlHeader),
    /// Mode 7.
    Private(PrivateHeader),
}

fn need(bytes: &[u8], n: usize) -> Result<(), Error> {
    if bytes.len() < n {
        Err(Error::Truncated {
            needed: n,
            got: bytes.len(),
        })
    } else {
        Ok(())
    }
}

fn ts(b: &[u8], at: usize) -> Timestamp {
    Timestamp(
        b.get(at..)
            .and_then(|s| s.first_chunk::<8>())
            .map_or(0, |c| u64::from_be_bytes(*c)),
    )
}

fn word(b: &[u8], at: usize) -> u32 {
    b.get(at..)
        .and_then(|s| s.first_chunk::<4>())
        .map_or(0, |c| u32::from_be_bytes(*c))
}

impl<'a> NtpMessage<'a> {
    /// Decodes one datagram. The mode in the first octet selects the layout.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let first = *bytes.first().ok_or(Error::Truncated { needed: 1, got: 0 })?;
        match Mode::from_first_octet(first) {
            Mode::Control => {
                need(bytes, CONTROL_HEADER_LEN)?;
                let h = bytes.first_chunk::<CONTROL_HEADER_LEN>().ok_or(Error::Truncated {
                    needed: CONTROL_HEADER_LEN,
                    got: bytes.len(),
                })?;
                let [b0, b1, s0, s1, t0, t1, a0, a1, o0, o1, c0, c1] = *h;
                Ok(Self::Control(ControlHeader {
                    version: (b0 >> 3) & 0x07,
                    response: b1 & 0x80 != 0,
                    error: b1 & 0x40 != 0,
                    more: b1 & 0x20 != 0,
                    opcode: b1 & 0x1F,
                    sequence: be_u16([s0, s1]),
                    status: be_u16([t0, t1]),
                    association_id: be_u16([a0, a1]),
                    offset: be_u16([o0, o1]),
                    count: be_u16([c0, c1]),
                    payload_len: bytes.len() - CONTROL_HEADER_LEN,
                }))
            }
            Mode::Private => {
                need(bytes, PRIVATE_HEADER_LEN)?;
                let h = bytes.first_chunk::<PRIVATE_HEADER_LEN>().ok_or(Error::Truncated {
                    needed: PRIVATE_HEADER_LEN,
                    got: bytes.len(),
                })?;
                let [b0, b1, imp, req, e0, e1, m0, m1] = *h;
                Ok(Self::Private(PrivateHeader {
                    response: b0 & 0x80 != 0,
                    more: b0 & 0x40 != 0,
                    version: (b0 >> 3) & 0x07,
                    authenticated: b1 & 0x80 != 0,
                    sequence: b1 & 0x7F,
                    implementation: imp,
                    request_code: req,
                    error: e0 >> 4,
                    item_count: be_u16([e0 & 0x0F, e1]),
                    item_size: be_u16([m0 & 0x0F, m1]),
                    payload_len: bytes.len() - PRIVATE_HEADER_LEN,
                }))
            }
            mode => {
                need(bytes, HEADER_LEN)?;
                let b = bytes;
                let byte = |i: usize| b.get(i).copied().unwrap_or(0);
                Ok(Self::Time(TimePacket {
                    leap: LeapIndicator::from_first_octet(first),
                    version: (first >> 3) & 0x07,
                    mode,
                    stratum: byte(1),
                    poll: i8::from_be_bytes([byte(2)]),
                    precision: i8::from_be_bytes([byte(3)]),
                    root_delay: ShortFormat(word(b, 4)),
                    root_dispersion: ShortFormat(word(b, 8)),
                    reference_id: word(b, 12).to_be_bytes(),
                    reference_ts: ts(b, 16),
                    origin_ts: ts(b, 24),
                    receive_ts: ts(b, 32),
                    transmit_ts: ts(b, 40),
                    trailer: b.get(HEADER_LEN..).unwrap_or(&[]),
                }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::vec::Vec;

    /// Synthetic NTPv4 server response, byte by byte:
    ///
    /// ```text
    /// off  bytes                     field
    /// 0    24                        LI=0 VN=4 Mode=4  (0b00_100_100)
    /// 1    02                        stratum 2
    /// 2    06                        poll 6 (64 s)
    /// 3    EC                        precision -20
    /// 4    00 00 00 10               root delay 16/65536 s
    /// 8    00 00 00 20               root dispersion 32/65536 s
    /// 12   C0 00 02 01               reference id 192.0.2.1 (RFC 5737)
    /// 16   E7 B0 00 00 00 00 00 00   reference timestamp
    /// 24   E7 B0 00 00 00 00 00 00   origin    (T1)
    /// 32   E7 B0 00 01 00 00 00 00   receive   (T2 = T1 + 1.0 s)
    /// 40   E7 B0 00 01 80 00 00 00   transmit  (T3 = T2 + 0.5 s)
    /// ```
    const SERVER_V4: [u8; 48] = [
        0x24, 0x02, 0x06, 0xEC, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x20, 0xC0, 0x00, 0x02,
        0x01, 0xE7, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xE7, 0xB0, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0xE7, 0xB0, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xE7, 0xB0, 0x00, 0x01, 0x80,
        0x00, 0x00, 0x00,
    ];

    fn time(bytes: &[u8]) -> TimePacket<'_> {
        match NtpMessage::parse(bytes).unwrap() {
            NtpMessage::Time(t) => t,
            other => panic!("expected time packet, got {other:?}"),
        }
    }

    #[test]
    fn decodes_every_header_field() {
        let t = time(&SERVER_V4);
        assert_eq!(t.leap, LeapIndicator::NoWarning);
        assert_eq!(t.version, 4);
        assert_eq!(t.mode, Mode::Server);
        assert_eq!(t.stratum, 2);
        assert_eq!(t.poll, 6);
        assert_eq!(t.precision, -20);
        assert_eq!(t.root_delay, ShortFormat(0x10));
        assert_eq!(t.root_dispersion, ShortFormat(0x20));
        assert_eq!(t.reference_id, [192, 0, 2, 1]);
        assert_eq!(t.origin_ts, Timestamp(0xE7B0_0000_0000_0000));
        assert_eq!(t.receive_ts, Timestamp(0xE7B0_0001_0000_0000));
        assert_eq!(t.transmit_ts, Timestamp(0xE7B0_0001_8000_0000));
        assert!(t.trailer().is_empty());
        assert_eq!(t.trailer_summary().mac, MacKind::None);
        assert_eq!(t.kiss_code(), None);
    }

    #[test]
    fn truncation_boundaries() {
        assert_eq!(NtpMessage::parse(&[]).unwrap_err(), Error::Truncated { needed: 1, got: 0 });
        assert_eq!(
            NtpMessage::parse(&SERVER_V4[..47]).unwrap_err(),
            Error::Truncated { needed: 48, got: 47 }
        );
        assert!(NtpMessage::parse(&SERVER_V4[..48]).is_ok());
        // Mode 6 needs 12, mode 7 needs 8.
        assert_eq!(
            NtpMessage::parse(&[0x16; 11]).unwrap_err(),
            Error::Truncated { needed: 12, got: 11 }
        );
        assert_eq!(
            NtpMessage::parse(&[0x17; 7]).unwrap_err(),
            Error::Truncated { needed: 8, got: 7 }
        );
    }

    #[test]
    fn leap_and_mode_bits() {
        assert_eq!(LeapIndicator::from_first_octet(0xC0), LeapIndicator::Unsynchronized);
        assert_eq!(LeapIndicator::from_first_octet(0x40), LeapIndicator::AddSecond);
        assert_eq!(LeapIndicator::from_first_octet(0x80), LeapIndicator::DeleteSecond);
        for v in 0..8u8 {
            assert_eq!(Mode::from_first_octet(v).to_u8(), v);
        }
        assert!(Mode::Server.is_server_like());
        assert!(!Mode::Client.is_server_like());
    }

    #[test]
    fn kiss_codes() {
        let mut p = SERVER_V4;
        p[1] = 0; // stratum 0
        p[12..16].copy_from_slice(b"RATE");
        assert_eq!(time(&p).kiss_code(), Some(KissCode::Rate));
        p[12..16].copy_from_slice(b"XYZ\0");
        assert_eq!(time(&p).kiss_code(), Some(KissCode::Other(*b"XYZ\0")));
        p[12..16].copy_from_slice(&[0xC0, 0x00, 0x02, 0x01]);
        assert_eq!(time(&p).kiss_code(), None, "non-ASCII refid is not a kiss code");
        p[12..16].copy_from_slice(b"A\0B\0");
        assert_eq!(time(&p).kiss_code(), None, "NUL only as trailing padding");
        assert!(KissCode::Deny.is_access_control());
        assert!(!KissCode::Step.is_access_control());
    }

    fn with_trailer(trailer: &[u8]) -> Vec<u8> {
        let mut v = SERVER_V4.to_vec();
        v.extend_from_slice(trailer);
        v
    }

    #[test]
    fn trailer_classification() {
        let mac20 = with_trailer(&[0, 0, 0, 7, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
        assert_eq!(time(&mac20).trailer_summary().mac, MacKind::Mac { key_id: 7, digest_len: 16 });
        let mac24 = with_trailer(&[0xAB; 24]);
        assert_eq!(
            time(&mac24).trailer_summary().mac,
            MacKind::Mac { key_id: 0xABAB_ABAB, digest_len: 20 }
        );
        let nak = with_trailer(&[0, 0, 0, 0]);
        assert_eq!(time(&nak).trailer_summary().mac, MacKind::CryptoNak);
        let bad4 = with_trailer(&[0, 0, 0, 1]);
        assert!(time(&bad4).trailer_summary().is_malformed());
        let odd = with_trailer(&[0; 7]);
        assert!(time(&odd).trailer_summary().is_malformed());
    }

    #[test]
    fn extension_fields_then_mac() {
        // Extension field: type 0x0104, length 16 (header 4 + 12 value octets),
        // then a 20-octet MAC: total trailer 36 > 24 so the field is walked.
        let mut tr = std::vec![0x01, 0x04, 0x00, 0x10];
        tr.extend_from_slice(&[0x55; 12]);
        tr.extend_from_slice(&[0, 0, 0, 9]);
        tr.extend_from_slice(&[0x66; 16]);
        let p = with_trailer(&tr);
        let t = time(&p);
        let s = t.trailer_summary();
        assert_eq!(s.extension_fields, 1);
        assert_eq!(s.mac, MacKind::Mac { key_id: 9, digest_len: 16 });
        let fields: Vec<_> = t.extension_fields().collect();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].field_type, 0x0104);
        assert_eq!(fields[0].value.len(), 12);
        assert!(!format!("{:?}", fields[0]).contains("85, 85"), "value bytes not printed");
    }

    #[test]
    fn malformed_extension_lengths() {
        // Length 3 (< 16), then filler so the trailer is > 24 octets.
        let mut tr = std::vec![0x01, 0x04, 0x00, 0x03];
        tr.extend_from_slice(&[0; 28]);
        assert!(time(&with_trailer(&tr)).trailer_summary().is_malformed());
        // Length 18 (not a multiple of 4).
        tr[3] = 18;
        assert!(time(&with_trailer(&tr)).trailer_summary().is_malformed());
        // Length larger than the remaining data.
        tr[2] = 0x01;
        tr[3] = 0x00;
        assert!(time(&with_trailer(&tr)).trailer_summary().is_malformed());
        // Exactly 28 octets: one 28-octet field without MAC is well formed.
        let mut ok = std::vec![0x02, 0x04, 0x00, 28];
        ok.extend_from_slice(&[0; 24]);
        let s = time(&with_trailer(&ok)).trailer_summary();
        assert_eq!((s.extension_fields, s.mac), (1, MacKind::None));
    }

    #[test]
    fn extension_field_walk_is_bounded() {
        // 17 minimal fields of 16 octets plus a 28-octet tail.
        let mut tr = Vec::new();
        for _ in 0..(MAX_EXTENSION_FIELDS + 1) {
            tr.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
            tr.extend_from_slice(&[0; 12]);
        }
        tr.extend_from_slice(&[0x00, 0x01, 0x00, 28]);
        tr.extend_from_slice(&[0; 24]);
        let p = with_trailer(&tr);
        let t = time(&p);
        assert!(t.trailer_summary().is_malformed());
        assert_eq!(t.extension_fields().count(), MAX_EXTENSION_FIELDS);
    }

    /// Mode 7 request as used in public monlist advisories:
    /// 17 = R0 M0 VN=2 Mode=7, 00 = A0 seq 0, 03 = implementation XNTPD,
    /// 2A = request code 42 (MON_GETLIST_1), then err/nitems and mbz/itemsize.
    #[test]
    fn private_monlist_request_decodes() {
        let p = [0x17, 0x00, 0x03, 0x2A, 0x00, 0x00, 0x00, 0x00];
        match NtpMessage::parse(&p).unwrap() {
            NtpMessage::Private(h) => {
                assert!(!h.response);
                assert_eq!(h.version, 2);
                assert_eq!(h.implementation, 3);
                assert_eq!(h.request_code, 42);
                assert!(h.is_monlist());
                assert_eq!(h.payload_len, 0);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Mode 6 read-variables request:
    /// 16 = LI0 VN=2 Mode=6, 02 = R0 E0 M0 opcode 2, seq 0x0001, status 0,
    /// association 0, offset 0, count 0.
    #[test]
    fn control_header_decodes() {
        let p = [0x16, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
        match NtpMessage::parse(&p).unwrap() {
            NtpMessage::Control(h) => {
                assert_eq!(h.version, 2);
                assert!(!h.response);
                assert_eq!(h.opcode, 2);
                assert_eq!(h.sequence, 1);
                assert!(!h.is_write_like());
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    /// RFC 9327 §2 Table 1: 3, 5, 6, 8, 9 and 31 change server state;
    /// 1, 2, 4 (reads), 7 (trap response), 10, 11, 12 (MRU / ordered list /
    /// nonce retrieval) do not.
    #[test]
    fn write_like_opcodes_match_rfc9327() {
        for op in 0..32u8 {
            let p = [0x16, op, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
            let NtpMessage::Control(h) = NtpMessage::parse(&p).unwrap() else {
                panic!("expected control header");
            };
            assert_eq!(h.opcode, op);
            assert_eq!(h.is_write_like(), matches!(op, 3 | 5 | 6 | 8 | 9 | 31), "opcode {op}");
        }
    }

    #[test]
    fn debug_hides_trailer_bytes() {
        let p = with_trailer(&[0xAB; 24]);
        let s = format!("{:?}", time(&p));
        assert!(s.contains("trailer_len: 24"));
        assert!(!s.contains("171, 171"), "0xAB bytes not printed");
    }
}
