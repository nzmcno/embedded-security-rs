//! Whole-message parsing (RFC 7252 §3).

use core::fmt;

use crate::option::{parse_options, CoapOption, OptionKind, Options};
use crate::{Code, Error, Header, MessageType};

/// Borrowed view of one CoAP message.
///
/// After [`parse_message`] succeeds, [`Message::options`] yields no errors.
/// `Debug` prints lengths only, never token, option or payload bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Message<'a> {
    /// Fixed header.
    pub header: Header,
    /// Token (0..=8 bytes).
    pub token: &'a [u8],
    options: &'a [u8],
    /// Payload after the 0xFF marker (never empty when `Some`).
    pub payload: Option<&'a [u8]>,
}

impl<'a> Message<'a> {
    /// Iterates the options in wire order.
    #[must_use]
    pub fn options(&self) -> Options<'a> {
        parse_options(self.options)
    }

    /// Encoded length of the options region.
    #[must_use]
    pub const fn options_len(&self) -> usize {
        self.options.len()
    }

    /// First option with the given kind.
    #[must_use]
    pub fn first_option(&self, kind: OptionKind) -> Option<CoapOption<'a>> {
        let number = kind.number();
        self.options()
            .filter_map(Result::ok)
            .find(|o| o.number == number)
    }

    /// `true` if at least one option of `kind` is present.
    #[must_use]
    pub fn has_option(&self, kind: OptionKind) -> bool {
        self.first_option(kind).is_some()
    }

    /// Message type shortcut.
    #[must_use]
    pub const fn message_type(&self) -> MessageType {
        self.header.message_type
    }

    /// Code shortcut.
    #[must_use]
    pub const fn code(&self) -> Code {
        self.header.code
    }
}

impl fmt::Debug for Message<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Message")
            .field("header", &self.header)
            .field("token_len", &self.token.len())
            .field("options_len", &self.options.len())
            .field("payload_len", &self.payload.map(<[u8]>::len))
            .finish()
    }
}

/// Parses one CoAP-over-UDP message occupying the whole of `input`.
///
/// # Errors
///
/// Any message format error listed in [`Error`].
pub fn parse_message(input: &[u8]) -> Result<Message<'_>, Error> {
    let (fixed, rest) = input.split_first_chunk::<4>().ok_or(Error::Truncated)?;
    let [first, code, id_hi, id_lo] = *fixed;
    let version = first >> 6;
    if version != 1 {
        return Err(Error::UnsupportedVersion(version));
    }
    let token_length = first & 0x0F;
    if token_length > 8 {
        return Err(Error::InvalidTokenLength(token_length));
    }
    let (token, after_token) = rest
        .split_at_checked(usize::from(token_length))
        .ok_or(Error::Truncated)?;

    // Walk the options once to validate their encoding and find the marker.
    // Bounded: every option consumes at least one byte.
    let mut iter = parse_options(after_token);
    for item in iter.by_ref() {
        item?;
    }
    let remainder = iter.remainder();
    let options_len = after_token.len().saturating_sub(remainder.len());
    let options = after_token.get(..options_len).unwrap_or(&[]);
    let payload = match remainder.split_first() {
        None => None,
        Some((_marker, payload)) if payload.is_empty() => {
            return Err(Error::EmptyPayloadAfterMarker);
        }
        Some((_marker, payload)) => Some(payload),
    };

    Ok(Message {
        header: Header {
            message_type: MessageType::from_bits(first >> 4),
            token_length,
            code: Code::from_raw(code),
            message_id: u16::from_be_bytes([id_hi, id_lo]),
        },
        token,
        options,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Method;
    use crate::CodeKind;

    #[test]
    fn get_with_uri_path() {
        let bytes = [
            0x40, // ver 1, CON, TKL 0
            0x01, // 0.01 GET
            0x12, 0x34, // message id
            0xB4, b't', b'e', b'm', b'p', // Uri-Path (delta 11) "temp"
        ];
        let m = parse_message(&bytes).unwrap();
        assert_eq!(m.message_type(), MessageType::Confirmable);
        assert_eq!(m.code().kind(), CodeKind::Request(Method::Get));
        assert_eq!(m.header.message_id, 0x1234);
        assert!(m.token.is_empty());
        assert_eq!(m.options_len(), 5);
        assert_eq!(m.payload, None);
        let path = m.first_option(OptionKind::UriPath).unwrap();
        assert_eq!(path.str_value(), Some("temp"));
    }

    #[test]
    fn token_and_payload() {
        let bytes = [
            0x62, // ver 1, ACK (2), TKL 2
            0x45, // 2.05 Content
            0x00, 0x07, // message id 7
            0xAB, 0xCD, // token
            0xC1, 0x00, // Content-Format (delta 12) length 1 value 0 (text/plain)
            0xFF, b'h', b'i', // payload marker + "hi"
        ];
        let m = parse_message(&bytes).unwrap();
        assert_eq!(m.message_type(), MessageType::Acknowledgement);
        assert_eq!(m.token, &[0xAB, 0xCD]);
        assert_eq!(m.payload, Some(&b"hi"[..]));
        assert_eq!(m.options().count(), 1);
        assert_eq!(
            m.first_option(OptionKind::ContentFormat).and_then(|o| o.uint_value()),
            Some(0)
        );
    }

    #[test]
    fn header_errors() {
        assert_eq!(parse_message(&[]), Err(Error::Truncated));
        assert_eq!(parse_message(&[0x40, 0x01, 0x00]), Err(Error::Truncated));
        // Version 2 (0x80).
        assert_eq!(parse_message(&[0x80, 0x01, 0, 0]), Err(Error::UnsupportedVersion(2)));
        // Version 0.
        assert_eq!(parse_message(&[0x00, 0x01, 0, 0]), Err(Error::UnsupportedVersion(0)));
        // TKL 9.
        assert_eq!(parse_message(&[0x49, 0x01, 0, 0]), Err(Error::InvalidTokenLength(9)));
        // TKL 15.
        assert_eq!(parse_message(&[0x4F, 0x01, 0, 0]), Err(Error::InvalidTokenLength(15)));
        // TKL 8 but only 7 token bytes.
        assert_eq!(
            parse_message(&[0x48, 0x01, 0, 0, 1, 2, 3, 4, 5, 6, 7]),
            Err(Error::Truncated)
        );
    }

    #[test]
    fn marker_without_payload() {
        assert_eq!(
            parse_message(&[0x50, 0x02, 0x00, 0x01, 0xFF]),
            Err(Error::EmptyPayloadAfterMarker)
        );
    }

    #[test]
    fn debug_has_lengths_only() {
        let bytes = [0x51, 0x02, 0x00, 0x01, 0x7A, 0xFF, b's', b'e', b'c'];
        let m = parse_message(&bytes).unwrap();
        let text = std::format!("{m:?}");
        assert!(text.contains("payload_len: Some(3)"));
        assert!(!text.contains("115")); // 's' as a decimal byte
    }

    #[test]
    fn eight_byte_token_maximum() {
        let bytes = [0x48, 0x01, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        let m = parse_message(&bytes).unwrap();
        assert_eq!(m.token.len(), 8);
        assert_eq!(m.header.token_length, 8);
    }
}
