//! Bounded, borrowed views of the control packets the analysis needs.
//!
//! Section references: MQTT 3.1.1 (OASIS Standard, 29 October 2014) §3.x and
//! MQTT 5.0 (OASIS Standard, 7 March 2019) §3.x. Wording is paraphrased.

use core::fmt;

use crate::header::{parse_fixed_header, FixedHeader};
use crate::wire::Reader;
use crate::{Error, PacketType, ProtocolName, ProtocolVersion, QoS};

/// Maximum number of user name bytes copied when capture is enabled.
pub const USERNAME_CAPTURE_CAPACITY: usize = 64;

/// Decoder options.
///
/// By default no identifying or secret material is copied: the user name is
/// recorded as a length only. Password bytes are never copied or exposed,
/// whatever the options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ParseOptions {
    capture_username: bool,
}

impl ParseOptions {
    /// Default options: no user name capture.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            capture_username: false,
        }
    }

    /// Enables or disables a bounded copy of the CONNECT user name
    /// (at most [`USERNAME_CAPTURE_CAPACITY`] bytes, redacted in `Debug`).
    #[must_use]
    pub const fn with_username_capture(self, enabled: bool) -> Self {
        Self {
            capture_username: enabled,
        }
    }

    /// Whether user name capture is enabled.
    #[must_use]
    pub const fn username_capture_enabled(&self) -> bool {
        self.capture_username
    }
}

/// Caller-enabled bounded copy of a CONNECT user name.
///
/// `Debug` prints only the length and whether the copy was truncated.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CapturedUsername {
    bytes: [u8; USERNAME_CAPTURE_CAPACITY],
    len: u8,
    truncated: bool,
}

impl CapturedUsername {
    fn capture(name: &str) -> Self {
        let mut end = name.len().min(USERNAME_CAPTURE_CAPACITY);
        // Bounded: at most 3 steps back to a UTF-8 character boundary.
        while end > 0 && !name.is_char_boundary(end) {
            end -= 1;
        }
        let src = name.as_bytes().get(..end).unwrap_or(&[]);
        let mut bytes = [0u8; USERNAME_CAPTURE_CAPACITY];
        if let Some(dst) = bytes.get_mut(..src.len()) {
            dst.copy_from_slice(src);
        }
        Self {
            bytes,
            len: u8::try_from(src.len()).unwrap_or(0),
            truncated: src.len() < name.len(),
        }
    }

    /// The captured (possibly truncated) user name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        let bytes = self.bytes.get(..usize::from(self.len)).unwrap_or(&[]);
        core::str::from_utf8(bytes).unwrap_or("")
    }

    /// Number of captured bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// `true` if the captured name is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `true` if the original user name was longer than the capture capacity.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }
}

impl fmt::Debug for CapturedUsername {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapturedUsername")
            .field("len", &self.len)
            .field("truncated", &self.truncated)
            .finish_non_exhaustive()
    }
}

/// Will metadata from a CONNECT packet. The will message itself is reduced to
/// its length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct WillInfo<'a> {
    /// Will topic (a topic name; validated separately).
    pub topic: &'a str,
    /// Length of the will message (payload not retained).
    pub message_len: u16,
    /// MQTT 5.0 will property block length (0 for 3.x).
    pub properties_len: u32,
}

/// CONNECT metadata (MQTT 3.1.1 §3.1, MQTT 5.0 §3.1).
///
/// The password is never stored: only [`ConnectInfo::password_present`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ConnectInfo<'a> {
    /// Protocol name.
    pub protocol_name: ProtocolName,
    /// Protocol level byte as received.
    pub protocol_level: u8,
    /// Version derived from the protocol level.
    pub version: ProtocolVersion,
    /// Raw connect flags byte.
    pub connect_flags: u8,
    /// Keep alive in seconds (0 disables the keep-alive mechanism).
    pub keep_alive_secs: u16,
    /// MQTT 5.0 CONNECT property block length (0 for 3.x).
    pub properties_len: u32,
    /// Client identifier length in bytes (the identifier is not retained).
    pub client_id_len: u16,
    /// Will metadata when the will flag is set.
    pub will: Option<WillInfo<'a>>,
    /// User name length when the user name flag is set.
    pub username_len: Option<u16>,
    /// Bounded user name copy, only when enabled in [`ParseOptions`].
    pub username: Option<CapturedUsername>,
    /// `true` if the password flag was set and a password field was present.
    pub password_present: bool,
}

impl ConnectInfo<'_> {
    /// Reserved flag (bit 0); must be 0.
    #[must_use]
    pub const fn reserved_flag(&self) -> bool {
        self.connect_flags & 0x01 != 0
    }

    /// Clean Session (3.x) / Clean Start (5.0) flag.
    #[must_use]
    pub const fn clean_session(&self) -> bool {
        self.connect_flags & 0x02 != 0
    }

    /// Will flag.
    #[must_use]
    pub const fn will_flag(&self) -> bool {
        self.connect_flags & 0x04 != 0
    }

    /// Raw will QoS bits (3 is invalid).
    #[must_use]
    pub const fn will_qos_bits(&self) -> u8 {
        (self.connect_flags >> 3) & 0x03
    }

    /// Will retain flag.
    #[must_use]
    pub const fn will_retain(&self) -> bool {
        self.connect_flags & 0x20 != 0
    }

    /// Password flag.
    #[must_use]
    pub const fn password_flag(&self) -> bool {
        self.connect_flags & 0x40 != 0
    }

    /// User name flag.
    #[must_use]
    pub const fn username_flag(&self) -> bool {
        self.connect_flags & 0x80 != 0
    }
}

/// Interpretation of a CONNACK return code (3.x, §3.2.2.3) or reason code
/// (5.0, §3.2.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConnackStatus {
    /// Connection accepted (code 0).
    Accepted,
    /// Unacceptable / unsupported protocol version (3.x: 1, 5.0: 0x84).
    UnsupportedProtocolVersion,
    /// Client identifier rejected / not valid (3.x: 2, 5.0: 0x85).
    ClientIdentifierRejected,
    /// Server unavailable (3.x: 3, 5.0: 0x88).
    ServerUnavailable,
    /// Bad user name or password (3.x: 4, 5.0: 0x86).
    BadCredentials,
    /// Not authorized (3.x: 5, 5.0: 0x87).
    NotAuthorized,
    /// Another MQTT 5.0 CONNACK failure reason code (≥ 0x80).
    OtherRefusal(u8),
    /// Code not defined for CONNACK in this protocol version.
    Invalid(u8),
}

impl ConnackStatus {
    /// Maps a CONNACK code for the given protocol version.
    #[must_use]
    pub const fn from_code(code: u8, version: ProtocolVersion) -> Self {
        match version {
            ProtocolVersion::V5 => match code {
                0x00 => Self::Accepted,
                0x84 => Self::UnsupportedProtocolVersion,
                0x85 => Self::ClientIdentifierRejected,
                0x86 => Self::BadCredentials,
                0x87 => Self::NotAuthorized,
                0x88 => Self::ServerUnavailable,
                0x80..=0x83 | 0x89 | 0x8A | 0x8C | 0x90 | 0x95 | 0x97 | 0x99..=0x9D | 0x9F => {
                    Self::OtherRefusal(code)
                }
                _ => Self::Invalid(code),
            },
            ProtocolVersion::V3_1 | ProtocolVersion::V3_1_1 => match code {
                0 => Self::Accepted,
                1 => Self::UnsupportedProtocolVersion,
                2 => Self::ClientIdentifierRejected,
                3 => Self::ServerUnavailable,
                4 => Self::BadCredentials,
                5 => Self::NotAuthorized,
                _ => Self::Invalid(code),
            },
        }
    }

    /// `true` for [`ConnackStatus::Accepted`].
    #[must_use]
    pub const fn is_accepted(self) -> bool {
        matches!(self, Self::Accepted)
    }
}

/// CONNACK metadata (MQTT 3.1.1 §3.2, MQTT 5.0 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ConnackInfo {
    /// Raw acknowledge flags byte (bits 7..1 reserved).
    pub ack_flags: u8,
    /// Raw return code / reason code.
    pub code: u8,
    /// MQTT 5.0 property block length (0 for 3.x or when absent).
    pub properties_len: u32,
    /// Version used to interpret [`ConnackInfo::code`].
    pub version: ProtocolVersion,
}

impl ConnackInfo {
    /// Session Present flag.
    #[must_use]
    pub const fn session_present(&self) -> bool {
        self.ack_flags & 0x01 != 0
    }

    /// Interpreted return/reason code.
    #[must_use]
    pub const fn status(&self) -> ConnackStatus {
        ConnackStatus::from_code(self.code, self.version)
    }
}

/// PUBLISH metadata (MQTT 3.1.1 §3.3, MQTT 5.0 §3.3). The payload is reduced
/// to its length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct PublishInfo<'a> {
    /// Fixed header flags (DUP, QoS, RETAIN).
    pub flags: u8,
    /// Topic name (UTF-8 validated, wildcard rules checked by validation).
    pub topic: &'a str,
    /// Packet identifier (present when the QoS bits are non-zero).
    pub packet_id: Option<u16>,
    /// MQTT 5.0 property block length (0 for 3.x).
    pub properties_len: u32,
    /// Application payload length (payload not retained).
    pub payload_len: usize,
}

impl PublishInfo<'_> {
    /// DUP flag.
    #[must_use]
    pub const fn dup(&self) -> bool {
        self.flags & 0x08 != 0
    }

    /// Raw QoS bits (3 is invalid).
    #[must_use]
    pub const fn qos_bits(&self) -> u8 {
        (self.flags >> 1) & 0x03
    }

    /// QoS level; `None` for the invalid value 3.
    #[must_use]
    pub const fn qos(&self) -> Option<QoS> {
        QoS::from_bits(self.qos_bits())
    }

    /// RETAIN flag.
    #[must_use]
    pub const fn retain(&self) -> bool {
        self.flags & 0x01 != 0
    }
}

/// One SUBSCRIBE entry: topic filter plus the options byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Subscription<'a> {
    /// Topic filter (UTF-8 validated; wildcard rules checked by validation).
    pub filter: &'a str,
    /// Raw subscription options byte (3.x: requested QoS + reserved bits).
    pub options: u8,
}

impl Subscription<'_> {
    /// Requested maximum QoS bits (3 is invalid).
    #[must_use]
    pub const fn qos_bits(&self) -> u8 {
        self.options & 0x03
    }

    /// MQTT 5.0 Retain Handling (bits 5..4; 3 is invalid).
    #[must_use]
    pub const fn retain_handling(&self) -> u8 {
        (self.options >> 4) & 0x03
    }

    /// MQTT 5.0 No Local flag (bit 2).
    #[must_use]
    pub const fn no_local(&self) -> bool {
        self.options & 0x04 != 0
    }

    /// MQTT 5.0 Retain As Published flag (bit 3).
    #[must_use]
    pub const fn retain_as_published(&self) -> bool {
        self.options & 0x08 != 0
    }
}

fn read_subscription<'a>(reader: &mut Reader<'a>) -> Result<Subscription<'a>, Error> {
    let filter = reader.utf8()?;
    let options = reader.u8()?;
    Ok(Subscription { filter, options })
}

/// Lazy iterator over SUBSCRIBE entries. Stops after the first error.
#[derive(Debug, Clone)]
pub struct Subscriptions<'a> {
    reader: Reader<'a>,
    failed: bool,
}

impl<'a> Subscriptions<'a> {
    const fn new(entries: &'a [u8]) -> Self {
        Self {
            reader: Reader::new(entries),
            failed: false,
        }
    }
}

impl<'a> Iterator for Subscriptions<'a> {
    type Item = Result<Subscription<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.reader.is_empty() {
            return None;
        }
        let item = read_subscription(&mut self.reader);
        if item.is_err() {
            self.failed = true;
        }
        Some(item)
    }
}

/// Lazy iterator over UNSUBSCRIBE topic filters. Stops after the first error.
#[derive(Debug, Clone)]
pub struct TopicFilters<'a> {
    reader: Reader<'a>,
    failed: bool,
}

impl<'a> TopicFilters<'a> {
    const fn new(entries: &'a [u8]) -> Self {
        Self {
            reader: Reader::new(entries),
            failed: false,
        }
    }
}

impl<'a> Iterator for TopicFilters<'a> {
    type Item = Result<&'a str, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.reader.is_empty() {
            return None;
        }
        let item = self.reader.utf8();
        if item.is_err() {
            self.failed = true;
        }
        Some(item)
    }
}

/// SUBSCRIBE metadata (MQTT 3.1.1 §3.8, MQTT 5.0 §3.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SubscribeInfo<'a> {
    /// Packet identifier.
    pub packet_id: u16,
    /// MQTT 5.0 property block length (0 for 3.x).
    pub properties_len: u32,
    /// Number of entries, saturating at `u16::MAX`.
    pub filter_count: u16,
    /// Version used to interpret the options bytes.
    pub version: ProtocolVersion,
    entries: &'a [u8],
}

impl<'a> SubscribeInfo<'a> {
    /// Iterates the entries. The structure was checked during parsing, so
    /// this iterator yields no errors for a value returned by [`parse_packet`].
    #[must_use]
    pub const fn subscriptions(&self) -> Subscriptions<'a> {
        Subscriptions::new(self.entries)
    }
}

/// UNSUBSCRIBE metadata (MQTT 3.1.1 §3.10, MQTT 5.0 §3.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct UnsubscribeInfo<'a> {
    /// Packet identifier.
    pub packet_id: u16,
    /// MQTT 5.0 property block length (0 for 3.x).
    pub properties_len: u32,
    /// Number of topic filters, saturating at `u16::MAX`.
    pub filter_count: u16,
    entries: &'a [u8],
}

impl<'a> UnsubscribeInfo<'a> {
    /// Iterates the topic filters (no errors for a value returned by
    /// [`parse_packet`]).
    #[must_use]
    pub const fn filters(&self) -> TopicFilters<'a> {
        TopicFilters::new(self.entries)
    }
}

/// Any other packet type: only the packet identifier is extracted where the
/// type has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct OtherInfo {
    /// Packet type.
    pub packet_type: PacketType,
    /// Packet identifier for PUBACK, PUBREC, PUBREL, PUBCOMP, SUBACK and
    /// UNSUBACK when the body holds at least two bytes.
    pub packet_id: Option<u16>,
}

/// Decoded packet body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Packet<'a> {
    /// CONNECT.
    Connect(ConnectInfo<'a>),
    /// CONNACK.
    Connack(ConnackInfo),
    /// PUBLISH.
    Publish(PublishInfo<'a>),
    /// SUBSCRIBE.
    Subscribe(SubscribeInfo<'a>),
    /// UNSUBSCRIBE.
    Unsubscribe(UnsubscribeInfo<'a>),
    /// Any other type, including the reserved types.
    Other(OtherInfo),
}

/// One decoded control packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Frame<'a> {
    /// Fixed header.
    pub header: FixedHeader,
    /// Decoded body.
    pub packet: Packet<'a>,
}

impl Frame<'_> {
    /// Number of input bytes this packet occupies (fixed header + body).
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        self.header.total_len().unwrap_or(usize::MAX)
    }
}

/// Decodes one control packet at the start of `input`.
///
/// `version` is the protocol version negotiated on the connection (from an
/// earlier CONNECT); it selects the MQTT 5.0 layout for non-CONNECT packets.
/// For CONNECT the version is taken from the packet itself. Bytes after the
/// packet are ignored; see [`Frame::encoded_len`].
///
/// # Errors
///
/// Any [`Error`] that prevents locating the fields the analysis needs.
pub fn parse_packet<'a>(
    input: &'a [u8],
    version: ProtocolVersion,
    options: &ParseOptions,
) -> Result<Frame<'a>, Error> {
    let header = parse_fixed_header(input)?;
    let total = header.total_len().ok_or(Error::Truncated)?;
    let body = input.get(header.header_len()..total).ok_or(Error::Truncated)?;
    let packet = match header.packet_type {
        PacketType::Connect => Packet::Connect(parse_connect(body, options)?),
        PacketType::Connack => Packet::Connack(parse_connack(body, version)?),
        PacketType::Publish => Packet::Publish(parse_publish(body, header.flags, version)?),
        PacketType::Subscribe => Packet::Subscribe(parse_subscribe(body, version)?),
        PacketType::Unsubscribe => Packet::Unsubscribe(parse_unsubscribe(body, version)?),
        other => Packet::Other(parse_other(other, body)),
    };
    Ok(Frame { header, packet })
}

fn len_u16(len: usize) -> u16 {
    // Lengths come from two-byte prefixes, so they always fit.
    u16::try_from(len).unwrap_or(u16::MAX)
}

fn parse_connect<'a>(body: &'a [u8], options: &ParseOptions) -> Result<ConnectInfo<'a>, Error> {
    let mut r = Reader::new(body);
    let protocol_name = match r.utf8()? {
        "MQTT" => ProtocolName::Mqtt,
        "MQIsdp" => ProtocolName::MqIsdp,
        _ => return Err(Error::UnknownProtocolName),
    };
    let protocol_level = r.u8()?;
    let version = ProtocolVersion::from_level(protocol_level)
        .ok_or(Error::UnsupportedProtocolLevel(protocol_level))?;
    let connect_flags = r.u8()?;
    let keep_alive_secs = r.u16_be()?;
    let properties_len = if version.is_v5() { r.skip_properties()? } else { 0 };

    let client_id = r.utf8()?;
    let client_id_len = len_u16(client_id.len());

    let will = if connect_flags & 0x04 != 0 {
        let will_properties_len = if version.is_v5() { r.skip_properties()? } else { 0 };
        let topic = r.utf8()?;
        let message_len = r.skip_binary()?;
        Some(WillInfo {
            topic,
            message_len,
            properties_len: will_properties_len,
        })
    } else {
        None
    };

    let (username_len, username) = if connect_flags & 0x80 != 0 {
        let name = r.utf8()?;
        let captured = if options.username_capture_enabled() {
            Some(CapturedUsername::capture(name))
        } else {
            None
        };
        (Some(len_u16(name.len())), captured)
    } else {
        (None, None)
    };

    // The password is Binary Data; its bytes are skipped, never retained.
    let password_present = if connect_flags & 0x40 != 0 {
        r.skip_binary()?;
        true
    } else {
        false
    };

    if !r.is_empty() {
        return Err(Error::TrailingBytes);
    }

    Ok(ConnectInfo {
        protocol_name,
        protocol_level,
        version,
        connect_flags,
        keep_alive_secs,
        properties_len,
        client_id_len,
        will,
        username_len,
        username,
        password_present,
    })
}

fn parse_connack(body: &[u8], version: ProtocolVersion) -> Result<ConnackInfo, Error> {
    let mut r = Reader::new(body);
    let ack_flags = r.u8()?;
    let code = r.u8()?;
    let mut properties_len = 0;
    if version.is_v5() {
        if !r.is_empty() {
            properties_len = r.skip_properties()?;
        }
        if !r.is_empty() {
            return Err(Error::TrailingBytes);
        }
    }
    // For 3.x, extra bytes are reported by validation as an unexpected
    // Remaining Length rather than failing the decode.
    Ok(ConnackInfo {
        ack_flags,
        code,
        properties_len,
        version,
    })
}

fn parse_publish(body: &[u8], flags: u8, version: ProtocolVersion) -> Result<PublishInfo<'_>, Error> {
    let mut r = Reader::new(body);
    let topic = r.utf8()?;
    // QoS bits 3 are invalid; the packet identifier is still read so that
    // the remaining layout matches QoS 1/2 (validation reports the QoS).
    let packet_id = if (flags >> 1) & 0x03 == 0 {
        None
    } else {
        Some(r.u16_be()?)
    };
    let properties_len = if version.is_v5() { r.skip_properties()? } else { 0 };
    Ok(PublishInfo {
        flags,
        topic,
        packet_id,
        properties_len,
        payload_len: r.remaining(),
    })
}

fn parse_subscribe(body: &[u8], version: ProtocolVersion) -> Result<SubscribeInfo<'_>, Error> {
    let mut r = Reader::new(body);
    let packet_id = r.u16_be()?;
    let properties_len = if version.is_v5() { r.skip_properties()? } else { 0 };
    let n = r.remaining();
    let entries = r.take(n)?;
    let mut filter_count: u16 = 0;
    for item in Subscriptions::new(entries) {
        item?;
        filter_count = filter_count.saturating_add(1);
    }
    Ok(SubscribeInfo {
        packet_id,
        properties_len,
        filter_count,
        version,
        entries,
    })
}

fn parse_unsubscribe(body: &[u8], version: ProtocolVersion) -> Result<UnsubscribeInfo<'_>, Error> {
    let mut r = Reader::new(body);
    let packet_id = r.u16_be()?;
    let properties_len = if version.is_v5() { r.skip_properties()? } else { 0 };
    let n = r.remaining();
    let entries = r.take(n)?;
    let mut filter_count: u16 = 0;
    for item in TopicFilters::new(entries) {
        item?;
        filter_count = filter_count.saturating_add(1);
    }
    Ok(UnsubscribeInfo {
        packet_id,
        properties_len,
        filter_count,
        entries,
    })
}

fn parse_other(packet_type: PacketType, body: &[u8]) -> OtherInfo {
    let has_packet_id = matches!(
        packet_type,
        PacketType::Puback
            | PacketType::Pubrec
            | PacketType::Pubrel
            | PacketType::Pubcomp
            | PacketType::Suback
            | PacketType::Unsuback
    );
    let packet_id = if has_packet_id {
        body.first_chunk::<2>().map(|b| u16::from_be_bytes(*b))
    } else {
        None
    };
    OtherInfo {
        packet_type,
        packet_id,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    const V311: ProtocolVersion = ProtocolVersion::V3_1_1;

    // CONNECT, MQTT 3.1.1, clean session, keep alive 60, client id "c1".
    const CONNECT_ANON: [u8; 16] = [
        0x10, 0x0E, // CONNECT, remaining length 14
        0x00, 0x04, b'M', b'Q', b'T', b'T', // protocol name
        0x04, // level 4 (3.1.1)
        0x02, // flags: clean session
        0x00, 0x3C, // keep alive 60 s
        0x00, 0x02, b'c', b'1', // client id
    ];

    // CONNECT 3.1.1 with user name "user" and password "s3cr3t".
    // Flags 0xC2 = user name | password | clean session.
    // Remaining length: 10 (variable header) + 4 (client id) + 6 (user) + 8 (password) = 28.
    const CONNECT_CREDS: [u8; 30] = [
        0x10, 0x1C, //
        0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, 0xC2, 0x00, 0x3C, //
        0x00, 0x02, b'c', b'1', //
        0x00, 0x04, b'u', b's', b'e', b'r', //
        0x00, 0x06, b's', b'3', b'c', b'r', b'3', b't', //
    ];

    #[test]
    fn connect_anonymous() {
        let frame = parse_packet(&CONNECT_ANON, V311, &ParseOptions::new()).unwrap();
        assert_eq!(frame.encoded_len(), 16);
        let Packet::Connect(c) = frame.packet else {
            panic!("expected connect, got {:?}", frame.packet);
        };
        assert_eq!(c.protocol_name, ProtocolName::Mqtt);
        assert_eq!(c.version, ProtocolVersion::V3_1_1);
        assert!(c.clean_session());
        assert!(!c.reserved_flag());
        assert_eq!(c.keep_alive_secs, 60);
        assert_eq!(c.client_id_len, 2);
        assert_eq!(c.username_len, None);
        assert!(!c.password_present);
        assert!(c.will.is_none());
    }

    #[test]
    fn connect_credentials_never_exposed() {
        let opts = ParseOptions::new().with_username_capture(true);
        let frame = parse_packet(&CONNECT_CREDS, V311, &opts).unwrap();
        let Packet::Connect(c) = frame.packet else {
            panic!("expected connect");
        };
        assert!(c.password_present);
        assert_eq!(c.username_len, Some(4));
        let captured = c.username.unwrap();
        assert_eq!(captured.as_str(), "user");
        assert!(!captured.is_truncated());
        let debug = format!("{frame:?}");
        assert!(!debug.contains("s3cr3t"), "password leaked: {debug}");
        assert!(!debug.contains("user\""), "username leaked: {debug}");
    }

    #[test]
    fn username_not_captured_by_default() {
        let frame = parse_packet(&CONNECT_CREDS, V311, &ParseOptions::default()).unwrap();
        let Packet::Connect(c) = frame.packet else {
            panic!("expected connect");
        };
        assert_eq!(c.username_len, Some(4));
        assert!(c.username.is_none());
    }

    #[test]
    fn username_capture_truncates_on_char_boundary() {
        // 63 ASCII bytes followed by a two-byte character: 65 bytes total.
        let mut name = std::string::String::new();
        for _ in 0..63 {
            name.push('a');
        }
        name.push('\u{e9}');
        let c = CapturedUsername::capture(&name);
        assert_eq!(c.len(), 63);
        assert!(c.is_truncated());
        assert_eq!(c.as_str().len(), 63);
        let exact = CapturedUsername::capture("abc");
        assert_eq!(exact.as_str(), "abc");
        assert!(!exact.is_truncated());
        assert!(CapturedUsername::capture("").is_empty());
    }

    #[test]
    fn connect_every_truncation_fails_cleanly() {
        for cut in 0..CONNECT_CREDS.len() {
            let r = parse_packet(&CONNECT_CREDS[..cut], V311, &ParseOptions::new());
            assert_eq!(r, Err(Error::Truncated), "cut at {cut}");
        }
    }

    #[test]
    fn connect_trailing_bytes_inside_body() {
        // Remaining length 15: one extra byte after the client id.
        let mut bytes = std::vec::Vec::from(CONNECT_ANON);
        bytes[1] = 0x0F;
        bytes.push(0xAA);
        assert_eq!(
            parse_packet(&bytes, V311, &ParseOptions::new()),
            Err(Error::TrailingBytes)
        );
    }

    #[test]
    fn connect_unknown_protocol() {
        let mut bytes = CONNECT_ANON;
        bytes[4] = b'X'; // "XQTT"
        assert_eq!(
            parse_packet(&bytes, V311, &ParseOptions::new()),
            Err(Error::UnknownProtocolName)
        );
        let mut bytes = CONNECT_ANON;
        bytes[8] = 0x06; // level 6
        assert_eq!(
            parse_packet(&bytes, V311, &ParseOptions::new()),
            Err(Error::UnsupportedProtocolLevel(6))
        );
    }

    #[test]
    fn connack_status_mapping() {
        use ConnackStatus as S;
        assert_eq!(S::from_code(0, V311), S::Accepted);
        assert_eq!(S::from_code(4, V311), S::BadCredentials);
        assert_eq!(S::from_code(5, V311), S::NotAuthorized);
        assert_eq!(S::from_code(6, V311), S::Invalid(6));
        assert_eq!(S::from_code(0x86, ProtocolVersion::V5), S::BadCredentials);
        assert_eq!(S::from_code(0x9F, ProtocolVersion::V5), S::OtherRefusal(0x9F));
        assert_eq!(S::from_code(0x8B, ProtocolVersion::V5), S::Invalid(0x8B));
        assert_eq!(S::from_code(0x01, ProtocolVersion::V5), S::Invalid(0x01));
    }

    #[test]
    fn other_packet_ids() {
        // PUBACK, remaining length 2, packet id 0x1234.
        let frame = parse_packet(&[0x40, 0x02, 0x12, 0x34], V311, &ParseOptions::new()).unwrap();
        assert_eq!(
            frame.packet,
            Packet::Other(OtherInfo {
                packet_type: PacketType::Puback,
                packet_id: Some(0x1234),
            })
        );
        // PINGRESP has no packet id.
        let frame = parse_packet(&[0xD0, 0x00], V311, &ParseOptions::new()).unwrap();
        assert_eq!(
            frame.packet,
            Packet::Other(OtherInfo {
                packet_type: PacketType::Pingresp,
                packet_id: None,
            })
        );
    }
}
