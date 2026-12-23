//! ESP-IDF log line prefix.
//!
//! Format: `L (timestamp) tag: message`, or `L tag: message` without timestamp
//! (`components/log/include/esp_log_format.h:16-19` and
//! `components/log/src/log_format_text.c:63-70`, ESP-IDF v6.1.1).

/// Longest timestamp accepted between the parentheses.
const MAX_TIMESTAMP: usize = 24;
/// Longest tag accepted.
const MAX_TAG: usize = 32;

/// A line split into its parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LogLine<'a> {
    /// Printed at Info level.
    pub(crate) is_info: bool,
    pub(crate) tag: &'a [u8],
    /// Message with leading blanks kept (partition rows start with one).
    pub(crate) message: &'a [u8],
}

/// Splits `text`, or returns `None` when it does not start with a log prefix.
pub(crate) fn parse_log_line(text: &[u8]) -> Option<LogLine<'_>> {
    let (&level, rest) = text.split_first()?;
    if !matches!(level, b'E' | b'W' | b'I' | b'D' | b'V') {
        return None;
    }
    let mut rest = rest.strip_prefix(b" ")?;
    if let Some(inner) = rest.strip_prefix(b"(") {
        let close = inner
            .iter()
            .take(MAX_TIMESTAMP + 1)
            .position(|b| *b == b')')?;
        let (timestamp, after) = inner.split_at_checked(close)?;
        let valid = timestamp.iter().any(u8::is_ascii_digit)
            && timestamp
                .iter()
                .all(|b| b.is_ascii_digit() || matches!(*b, b':' | b'.' | b'-' | b' '));
        if !valid {
            return None;
        }
        rest = after.strip_prefix(b") ")?;
    }
    let colon = rest
        .iter()
        .take(MAX_TAG + 1)
        .position(|b| *b == b':')?;
    let (tag, after) = rest.split_at_checked(colon)?;
    if tag.is_empty() || !tag.iter().all(u8::is_ascii_graphic) {
        return None;
    }
    let message = after.get(1..)?;
    Some(LogLine {
        is_info: level == b'I',
        tag,
        message: message.strip_prefix(b" ").unwrap_or(message),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(text: &[u8]) -> Option<(bool, &[u8], &[u8])> {
        parse_log_line(text).map(|l| (l.is_info, l.tag, l.message))
    }

    #[test]
    fn accepts_every_documented_timestamp_form() {
        for text in [
            &b"I (27) boot: hello"[..],
            b"I (  27) boot: hello",
            b"I (00:01:30.000) boot: hello",
            b"I (26-12-23 00:01:30.000) boot: hello",
            b"I (1718795571035) boot: hello",
            b"I boot: hello",
        ] {
            assert_eq!(parts(text), Some((true, &b"boot"[..], &b"hello"[..])));
        }
    }

    #[test]
    fn levels() {
        for level in [b'E', b'W', b'D', b'V'] {
            let text = [level, b' ', b't', b':', b' ', b'm'];
            assert_eq!(parts(&text), Some((false, &b"t"[..], &b"m"[..])));
        }
        assert_eq!(parts(b"X t: m"), None);
        assert_eq!(parts(b"i t: m"), None);
    }

    #[test]
    fn keeps_message_indentation_and_missing_space() {
        assert_eq!(
            parts(b"I (1) boot:  0 nvs"),
            Some((true, &b"boot"[..], &b" 0 nvs"[..]))
        );
        assert_eq!(
            parts(b"I (1) wifi:mode"),
            Some((true, &b"wifi"[..], &b"mode"[..]))
        );
        assert_eq!(parts(b"I t:"), Some((true, &b"t"[..], &b""[..])));
    }

    #[test]
    fn rejects_other_text() {
        for text in [
            &b""[..],
            b"I",
            b"I ",
            b"I (",
            b"I (12",
            b"I (12)boot: x",
            b"I () boot: x",
            b"I (abc) boot: x",
            b"I (1234567890123456789012345) boot: x",
            b"I : x",
            b"I am here: x",
            b"I no colon",
            b"ESP-ROM:esp32s3-20210327",
        ] {
            assert_eq!(parts(text), None);
        }
    }

    #[test]
    fn tag_length_boundary() {
        let mut text = std::vec::Vec::from(&b"I "[..]);
        text.extend_from_slice(&[b't'; MAX_TAG]);
        text.extend_from_slice(b": m");
        assert!(parse_log_line(&text).is_some());
        text.insert(2, b't');
        assert!(parse_log_line(&text).is_none());
    }
}
