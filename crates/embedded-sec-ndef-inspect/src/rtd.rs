//! Typed views of NFC Forum well-known record types (RTDs).
//!
//! Interpreted types: Text (`T`), URI (`U`) and Smart Poster (`Sp`).
//! Structures are paraphrased from the NFC Forum "Text Record Type
//! Definition", "URI Record Type Definition" and "Smart Poster Record Type
//! Definition" technical specifications (member specifications; titles cited,
//! text not reproduced). The URI prefix table is reproduced as a list of facts.

use core::fmt;

use crate::error::Error;
use crate::message::{records, validate_message, Limits};
use crate::record::Tnf;

/// Well-known type name of the Text RTD.
pub const TYPE_TEXT: &[u8] = b"T";
/// Well-known type name of the URI RTD.
pub const TYPE_URI: &[u8] = b"U";
/// Well-known type name of the Smart Poster RTD.
pub const TYPE_SMART_POSTER: &[u8] = b"Sp";

/// Text encoding signalled by bit 7 of the Text RTD status octet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TextEncoding {
    /// Bit 7 clear.
    Utf8,
    /// Bit 7 set. Byte order: big-endian unless a byte-order mark says otherwise.
    Utf16,
}

/// Borrowed view of a Text record payload.
///
/// `Debug` prints lengths and flags, never the text.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TextRecord<'a> {
    status: u8,
    language: &'a [u8],
    text: &'a [u8],
}

impl<'a> TextRecord<'a> {
    /// Mask of the encoding bit in the status octet.
    pub const STATUS_UTF16: u8 = 0x80;
    /// Mask of the reserved bit in the status octet (must be zero).
    pub const STATUS_RESERVED: u8 = 0x40;
    /// Mask of the language-code length in the status octet.
    pub const STATUS_LANG_LEN: u8 = 0x3F;

    /// The raw status octet.
    #[must_use]
    pub const fn status(&self) -> u8 {
        self.status
    }

    /// Encoding of the text.
    #[must_use]
    pub const fn encoding(&self) -> TextEncoding {
        if self.status & Self::STATUS_UTF16 != 0 {
            TextEncoding::Utf16
        } else {
            TextEncoding::Utf8
        }
    }

    /// `true` when the reserved status bit is set (a specification violation).
    #[must_use]
    pub const fn reserved_bit_set(&self) -> bool {
        self.status & Self::STATUS_RESERVED != 0
    }

    /// Raw IANA language code bytes.
    #[must_use]
    pub const fn language(&self) -> &'a [u8] {
        self.language
    }

    /// The language code as `&str` when it is ASCII.
    #[must_use]
    pub fn language_str(&self) -> Option<&'a str> {
        if self.language.is_ascii() {
            core::str::from_utf8(self.language).ok()
        } else {
            None
        }
    }

    /// Conservative syntax check of the language code: non-empty, ASCII
    /// letters, digits and `-` only, not starting or ending with `-`.
    ///
    /// This is a shape check in the spirit of IANA/BCP 47 tags, not a registry
    /// lookup. An empty code is reported as not well formed.
    #[must_use]
    pub fn language_is_well_formed(&self) -> bool {
        let lang = self.language;
        !lang.is_empty()
            && lang.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
            && lang.first() != Some(&b'-')
            && lang.last() != Some(&b'-')
    }

    /// Raw encoded text bytes (after the language code).
    #[must_use]
    pub const fn text_bytes(&self) -> &'a [u8] {
        self.text
    }

    /// The text as `&str` when the encoding is UTF-8 and the bytes are valid.
    ///
    /// UTF-16 text is never converted (that would need allocation); use
    /// [`TextRecord::is_text_encoding_valid`] to validate it.
    #[must_use]
    pub fn text_utf8(&self) -> Option<&'a str> {
        match self.encoding() {
            TextEncoding::Utf8 => core::str::from_utf8(self.text).ok(),
            TextEncoding::Utf16 => None,
        }
    }

    /// Validates the text bytes against the signalled encoding.
    ///
    /// UTF-16: even length, well-formed surrogate pairs; a leading byte-order
    /// mark (`FE FF` or `FF FE`) selects the byte order, otherwise big-endian.
    #[must_use]
    pub fn is_text_encoding_valid(&self) -> bool {
        match self.encoding() {
            TextEncoding::Utf8 => core::str::from_utf8(self.text).is_ok(),
            TextEncoding::Utf16 => utf16_valid(self.text),
        }
    }
}

impl fmt::Debug for TextRecord<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TextRecord")
            .field("encoding", &self.encoding())
            .field("reserved_bit_set", &self.reserved_bit_set())
            .field("language_len", &self.language.len())
            .field("text_len", &self.text.len())
            .field("text", &"<redacted>")
            .finish()
    }
}

fn utf16_valid(bytes: &[u8]) -> bool {
    if bytes.len() % 2 != 0 {
        return false;
    }
    let (little_endian, body) = match bytes {
        [0xFF, 0xFE, rest @ ..] => (true, rest),
        [0xFE, 0xFF, rest @ ..] => (false, rest),
        _ => (false, bytes),
    };
    let units = body.chunks_exact(2).map(|pair| {
        let pair = [
            pair.first().copied().unwrap_or(0),
            pair.get(1).copied().unwrap_or(0),
        ];
        if little_endian {
            u16::from_le_bytes(pair)
        } else {
            u16::from_be_bytes(pair)
        }
    });
    core::char::decode_utf16(units).all(|unit| unit.is_ok())
}

/// Parses a Text RTD payload.
///
/// # Errors
///
/// [`Error::Truncated`] (offset 0) if the payload is empty or shorter than the
/// language-code length announced by the status octet.
pub fn parse_text(payload: &[u8]) -> Result<TextRecord<'_>, Error> {
    let truncated = Error::Truncated { offset: 0 };
    let (&status, rest) = payload.split_first().ok_or(truncated)?;
    let lang_len = usize::from(status & TextRecord::STATUS_LANG_LEN);
    let (language, text) = rest.split_at_checked(lang_len).ok_or(truncated)?;
    Ok(TextRecord {
        status,
        language,
        text,
    })
}

/// URI identifier codes 0x00..=0x23 and the prefixes they abbreviate, per the
/// URI RTD. Codes 0x24..=0xFF are reserved for future use.
pub const URI_PREFIXES: [&str; 36] = [
    "",                           // 0x00: no prefix
    "http://www.",                // 0x01
    "https://www.",               // 0x02
    "http://",                    // 0x03
    "https://",                   // 0x04
    "tel:",                       // 0x05
    "mailto:",                    // 0x06
    "ftp://anonymous:anonymous@", // 0x07
    "ftp://ftp.",                 // 0x08
    "ftps://",                    // 0x09
    "sftp://",                    // 0x0A
    "smb://",                     // 0x0B
    "nfs://",                     // 0x0C
    "ftp://",                     // 0x0D
    "dav://",                     // 0x0E
    "news:",                      // 0x0F
    "telnet://",                  // 0x10
    "imap:",                      // 0x11
    "rtsp://",                    // 0x12
    "urn:",                       // 0x13
    "pop:",                       // 0x14
    "sip:",                       // 0x15
    "sips:",                      // 0x16
    "tftp:",                      // 0x17
    "btspp://",                   // 0x18
    "btl2cap://",                 // 0x19
    "btgoep://",                  // 0x1A
    "tcpobex://",                 // 0x1B
    "irdaobex://",                // 0x1C
    "file://",                    // 0x1D
    "urn:epc:id:",                // 0x1E
    "urn:epc:tag:",               // 0x1F
    "urn:epc:pat:",               // 0x20
    "urn:epc:raw:",               // 0x21
    "urn:epc:",                   // 0x22
    "urn:nfc:",                   // 0x23
];

/// The prefix abbreviated by a URI identifier code, or `None` for a reserved code.
#[must_use]
pub fn uri_prefix(code: u8) -> Option<&'static str> {
    URI_PREFIXES.get(usize::from(code)).copied()
}

/// Borrowed view of a URI record payload.
///
/// `Debug` prints the identifier code and remainder length, never the URI.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UriRecord<'a> {
    code: u8,
    remainder: &'a [u8],
}

impl<'a> UriRecord<'a> {
    /// The identifier code octet.
    #[must_use]
    pub const fn prefix_code(&self) -> u8 {
        self.code
    }

    /// The abbreviated prefix, or `None` when the code is reserved.
    #[must_use]
    pub fn prefix(&self) -> Option<&'static str> {
        uri_prefix(self.code)
    }

    /// The URI field following the identifier code (UTF-8 per the RTD).
    #[must_use]
    pub const fn remainder(&self) -> &'a [u8] {
        self.remainder
    }

    /// The URI field as `&str` when it is valid UTF-8.
    #[must_use]
    pub fn remainder_str(&self) -> Option<&'a str> {
        core::str::from_utf8(self.remainder).ok()
    }

    /// Length of the full URI (prefix + remainder); a reserved code counts
    /// as an empty prefix.
    #[must_use]
    pub fn uri_len(&self) -> usize {
        self.prefix()
            .map_or(0, str::len)
            .saturating_add(self.remainder.len())
    }
}

impl fmt::Debug for UriRecord<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UriRecord")
            .field("prefix_code", &self.code)
            .field("remainder_len", &self.remainder.len())
            .field("uri", &"<redacted>")
            .finish()
    }
}

/// Parses a URI RTD payload.
///
/// # Errors
///
/// [`Error::Truncated`] (offset 0) if the payload is empty.
pub fn parse_uri(payload: &[u8]) -> Result<UriRecord<'_>, Error> {
    let (&code, remainder) = payload
        .split_first()
        .ok_or(Error::Truncated { offset: 0 })?;
    Ok(UriRecord { code, remainder })
}

/// Smart Poster action record (`act`) value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SmartPosterAction {
    /// 0x00: do the action (e.g. open the URI).
    DoAction,
    /// 0x01: save for later.
    Save,
    /// 0x02: open for editing.
    Edit,
    /// Reserved value.
    Unknown(u8),
}

impl SmartPosterAction {
    /// Decodes an action octet.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Self {
        match byte {
            0x00 => Self::DoAction,
            0x01 => Self::Save,
            0x02 => Self::Edit,
            other => Self::Unknown(other),
        }
    }
}

/// Summary of a Smart Poster payload (a nested NDEF message).
///
/// The Smart Poster RTD requires exactly one URI record; optional records are
/// titles (`T`), action (`act`, 1 octet), size (`s`, 4 octets big-endian),
/// type (`t`) and icons (media-type records `image/*` or `video/*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SmartPoster<'a> {
    /// The first URI record, if any.
    pub uri: Option<UriRecord<'a>>,
    /// Number of URI records (valid posters have exactly one).
    pub uri_count: u16,
    /// Number of Title records.
    pub title_count: u16,
    /// Decoded action, when an `act` record with a 1-octet payload exists.
    pub action: Option<SmartPosterAction>,
    /// Declared size of the referenced content, from an `s` record.
    pub size: Option<u32>,
    /// `true` when a `t` (type) record is present.
    pub type_present: bool,
    /// Number of icon records.
    pub icon_count: u16,
    /// Number of `act` or `s` records with a wrong payload length.
    pub malformed_fields: u16,
    /// Number of chunk records skipped (not interpreted).
    pub chunked_records: u16,
    /// Total number of nested records.
    pub record_count: u16,
}

fn starts_with_ignore_case(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// Parses and summarises a Smart Poster payload. Nested records are not
/// interpreted recursively (a Smart Poster inside a Smart Poster is only
/// counted in `record_count`).
///
/// # Errors
///
/// Any structural error of the nested message, see [`validate_message`].
pub fn parse_smart_poster<'a>(payload: &'a [u8], limits: &Limits) -> Result<SmartPoster<'a>, Error> {
    validate_message(payload, limits)?;
    let mut sp = SmartPoster {
        uri: None,
        uri_count: 0,
        title_count: 0,
        action: None,
        size: None,
        type_present: false,
        icon_count: 0,
        malformed_fields: 0,
        chunked_records: 0,
        record_count: 0,
    };
    let mut in_chunk = false;
    for record in records(payload, limits) {
        let record = record?;
        sp.record_count = sp.record_count.saturating_add(1);
        let is_chunk_part = in_chunk || record.header().cf();
        in_chunk = record.header().cf();
        if is_chunk_part {
            sp.chunked_records = sp.chunked_records.saturating_add(1);
            continue;
        }
        match record.tnf() {
            Tnf::WellKnown => match record.type_field() {
                b"U" => {
                    sp.uri_count = sp.uri_count.saturating_add(1);
                    if sp.uri.is_none() {
                        sp.uri = parse_uri(record.payload()).ok();
                    }
                }
                b"T" => sp.title_count = sp.title_count.saturating_add(1),
                b"act" => match record.payload() {
                    [byte] => sp.action = Some(SmartPosterAction::from_byte(*byte)),
                    _ => sp.malformed_fields = sp.malformed_fields.saturating_add(1),
                },
                b"s" => match record.payload().first_chunk::<4>() {
                    Some(bytes) if record.payload().len() == 4 => {
                        sp.size = Some(u32::from_be_bytes(*bytes));
                    }
                    _ => sp.malformed_fields = sp.malformed_fields.saturating_add(1),
                },
                b"t" => sp.type_present = true,
                _ => {}
            },
            Tnf::MediaType => {
                let ty = record.type_field();
                if starts_with_ignore_case(ty, b"image/") || starts_with_ignore_case(ty, b"video/") {
                    sp.icon_count = sp.icon_count.saturating_add(1);
                }
            }
            Tnf::Empty
            | Tnf::AbsoluteUri
            | Tnf::External
            | Tnf::Unknown
            | Tnf::Unchanged
            | Tnf::Reserved => {}
        }
    }
    Ok(sp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn text_utf8_ok() {
        // status 0x02: UTF-8, language length 2; "en"; "hello"
        let payload = [0x02, b'e', b'n', b'h', b'e', b'l', b'l', b'o'];
        let t = parse_text(&payload).unwrap();
        assert_eq!(t.encoding(), TextEncoding::Utf8);
        assert!(!t.reserved_bit_set());
        assert_eq!(t.language_str(), Some("en"));
        assert!(t.language_is_well_formed());
        assert_eq!(t.text_utf8(), Some("hello"));
        assert!(t.is_text_encoding_valid());
    }

    #[test]
    fn text_language_overruns_payload() {
        // status says language length 5 but only 2 bytes follow
        assert_eq!(parse_text(&[0x05, b'e', b'n']), Err(Error::Truncated { offset: 0 }));
        assert_eq!(parse_text(&[]), Err(Error::Truncated { offset: 0 }));
    }

    #[test]
    fn text_language_boundary_max_63() {
        // 0x3F = 63 language bytes, zero text bytes
        let mut payload = std::vec![0x3F_u8];
        payload.extend(core::iter::repeat(b'a').take(63));
        let t = parse_text(&payload).unwrap();
        assert_eq!(t.language().len(), 63);
        assert!(t.text_bytes().is_empty());
    }

    #[test]
    fn text_reserved_bit_and_bad_language() {
        // 0x42: reserved bit + length 2; language "e\xFF" is not ASCII
        let t = parse_text(&[0x42, b'e', 0xFF]).unwrap();
        assert!(t.reserved_bit_set());
        assert_eq!(t.language_str(), None);
        assert!(!t.language_is_well_formed());
        // Empty language code is not well formed.
        let t = parse_text(&[0x00, b'x']).unwrap();
        assert!(!t.language_is_well_formed());
        // Leading hyphen
        let t = parse_text(&[0x02, b'-', b'a']).unwrap();
        assert!(!t.language_is_well_formed());
    }

    #[test]
    fn text_invalid_utf8() {
        let t = parse_text(&[0x02, b'e', b'n', 0xC3]).unwrap();
        assert!(!t.is_text_encoding_valid());
        assert_eq!(t.text_utf8(), None);
    }

    #[test]
    fn text_utf16_validation() {
        // 0x82: UTF-16, language length 2. "A" big-endian = 00 41.
        let t = parse_text(&[0x82, b'e', b'n', 0x00, 0x41]).unwrap();
        assert_eq!(t.encoding(), TextEncoding::Utf16);
        assert!(t.is_text_encoding_valid());
        assert_eq!(t.text_utf8(), None);
        // Odd length is invalid.
        let t = parse_text(&[0x82, b'e', b'n', 0x00]).unwrap();
        assert!(!t.is_text_encoding_valid());
        // Lone high surrogate D800 (big-endian) is invalid.
        let t = parse_text(&[0x82, b'e', b'n', 0xD8, 0x00]).unwrap();
        assert!(!t.is_text_encoding_valid());
        // Little-endian BOM FF FE then "A" = 41 00.
        let t = parse_text(&[0x82, b'e', b'n', 0xFF, 0xFE, 0x41, 0x00]).unwrap();
        assert!(t.is_text_encoding_valid());
        // Surrogate pair D83D DE00 (U+1F600) big-endian is valid.
        let t = parse_text(&[0x82, b'e', b'n', 0xD8, 0x3D, 0xDE, 0x00]).unwrap();
        assert!(t.is_text_encoding_valid());
    }

    #[test]
    fn text_debug_redacts() {
        let t = parse_text(&[0x02, b'e', b'n', b's', b'e', b'c', b'r', b'e', b't']).unwrap();
        let s = format!("{t:?}");
        assert!(!s.contains("secret"));
        assert!(s.contains("<redacted>"));
    }

    #[test]
    fn uri_prefix_table_boundaries() {
        assert_eq!(uri_prefix(0x00), Some(""));
        assert_eq!(uri_prefix(0x04), Some("https://"));
        assert_eq!(uri_prefix(0x23), Some("urn:nfc:"));
        assert_eq!(uri_prefix(0x24), None);
        assert_eq!(uri_prefix(0xFF), None);
    }

    #[test]
    fn uri_parse() {
        let u = parse_uri(&[0x04, b'a', b'.', b'b']).unwrap();
        assert_eq!(u.prefix_code(), 0x04);
        assert_eq!(u.prefix(), Some("https://"));
        assert_eq!(u.remainder_str(), Some("a.b"));
        assert_eq!(u.uri_len(), 8 + 3);
        assert_eq!(parse_uri(&[]), Err(Error::Truncated { offset: 0 }));
        let reserved = parse_uri(&[0x30, b'x']).unwrap();
        assert_eq!(reserved.prefix(), None);
        assert_eq!(reserved.uri_len(), 1);
    }

    #[test]
    fn uri_debug_redacts() {
        let u = parse_uri(&[0x04, b'p', b'r', b'i', b'v']).unwrap();
        assert!(!format!("{u:?}").contains("priv"));
    }

    #[test]
    fn smart_poster_summary() {
        // Nested message: U (MB|SR = 0x91) "https://" + "a"; act (SR = 0x11) 0x01; T (ME|SR = 0x51)
        let payload = [
            0x91, 0x01, 0x02, b'U', 0x04, b'a', // URI
            0x11, 0x03, 0x01, b'a', b'c', b't', 0x01, // action: save
            0x51, 0x01, 0x03, b'T', 0x02, b'e', b'n', // title, empty text
        ];
        let sp = parse_smart_poster(&payload, &Limits::new()).unwrap();
        assert_eq!(sp.uri_count, 1);
        assert_eq!(sp.uri.map(|u| u.prefix_code()), Some(0x04));
        assert_eq!(sp.action, Some(SmartPosterAction::Save));
        assert_eq!(sp.title_count, 1);
        assert_eq!(sp.record_count, 3);
        assert_eq!(sp.malformed_fields, 0);
    }

    #[test]
    fn smart_poster_malformed_fields_and_icons() {
        let payload = [
            0x91, 0x03, 0x02, b'a', b'c', b't', 0x00, 0x00, // act with 2 bytes: malformed
            0x11, 0x01, 0x03, b's', 0x00, 0x00, 0x01, // size with 3 bytes: malformed
            0x52, 0x09, 0x00, b'i', b'm', b'a', b'g', b'e', b'/', b'p', b'n', b'g', // icon
        ];
        let sp = parse_smart_poster(&payload, &Limits::new()).unwrap();
        assert_eq!(sp.uri_count, 0);
        assert_eq!(sp.malformed_fields, 2);
        assert_eq!(sp.icon_count, 1);
        assert_eq!(sp.action, None);
    }

    #[test]
    fn smart_poster_size_decodes_big_endian() {
        let payload = [0xD1, 0x01, 0x04, b's', 0x00, 0x00, 0x01, 0x00];
        let sp = parse_smart_poster(&payload, &Limits::new()).unwrap();
        assert_eq!(sp.size, Some(256));
    }

    #[test]
    fn smart_poster_invalid_nested_message() {
        assert_eq!(parse_smart_poster(&[], &Limits::new()), Err(Error::Empty));
        // Missing ME
        assert_eq!(
            parse_smart_poster(&[0x91, 0x01, 0x00, b'U'], &Limits::new()),
            Err(Error::MissingMessageEnd)
        );
    }

    #[test]
    fn action_decoding() {
        assert_eq!(SmartPosterAction::from_byte(0), SmartPosterAction::DoAction);
        assert_eq!(SmartPosterAction::from_byte(2), SmartPosterAction::Edit);
        assert_eq!(SmartPosterAction::from_byte(3), SmartPosterAction::Unknown(3));
    }
}
