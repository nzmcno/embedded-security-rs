//! RFC 3164 (BSD syslog) **heuristic** parser.
//!
//! RFC 3164 is informational: it documents observed practice rather than a
//! strict grammar, and real senders deviate widely. This parser is therefore a
//! best-effort heuristic. Every component except the message is optional; when
//! a component does not match the expected shape the parser leaves it `None`
//! and treats the remaining bytes as message text instead of failing.

use crate::cursor::{is_print_us_ascii, Cursor};
use crate::limits::prepare_line;
use crate::rfc5424::{parse_pri, MAX_HOSTNAME_LEN, MAX_PROC_ID_LEN};
use crate::text::Text;
use crate::{Facility, Limits, ParseError, Severity};

/// Maximum TAG length accepted by the heuristic (RFC 3164 §4.1.3 says the TAG
/// "MUST NOT exceed 32 characters"; 48 tolerates common longer program names).
pub const MAX_TAG_LEN: usize = 48;

const MONTHS: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

/// Length of an RFC 3164 TIMESTAMP (`Mmm dd hh:mm:ss`).
const BSD_TIMESTAMP_LEN: usize = 15;

/// A best-effort RFC 3164 record borrowing the input line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Rfc3164Record<'a> {
    /// Facility, if a `<PRI>` was present.
    pub facility: Option<Facility>,
    /// Severity, if a `<PRI>` was present.
    pub severity: Option<Severity>,
    /// `Mmm dd hh:mm:ss` text, if recognised (no year, no zone).
    pub timestamp: Option<&'a [u8]>,
    /// HOSTNAME, recognised only directly after a timestamp.
    pub hostname: Option<&'a [u8]>,
    /// TAG (program name), if recognised.
    pub tag: Option<&'a [u8]>,
    /// Process id from `TAG[pid]`, if present.
    pub proc_id: Option<&'a [u8]>,
    /// Remaining message text.
    pub message: Text<'a>,
}

/// `true` if `ts` is exactly `Mmm dd hh:mm:ss` with plausible ranges.
/// The day may be space-padded (`Oct  1`) or zero-padded (`Oct 01`).
pub(crate) fn is_bsd_timestamp(ts: &[u8]) -> bool {
    if ts.len() != BSD_TIMESTAMP_LEN {
        return false;
    }
    let Some(month) = ts.get(0..3) else {
        return false;
    };
    if !MONTHS.iter().any(|m| m.as_slice() == month) {
        return false;
    }
    let byte = |i: usize| ts.get(i).copied().unwrap_or(0);
    let digit = |i: usize| {
        let b = byte(i);
        if b.is_ascii_digit() {
            Some(b - b'0')
        } else {
            None
        }
    };
    let two = |i: usize| -> Option<u8> { Some(digit(i)? * 10 + digit(i + 1)?) };
    if byte(3) != b' ' || byte(6) != b' ' || byte(9) != b':' || byte(12) != b':' {
        return false;
    }
    let day = match (byte(4), digit(5)) {
        (b' ', Some(d)) => d,
        (_, Some(_)) => match two(4) {
            Some(d) => d,
            None => return false,
        },
        _ => return false,
    };
    let (Some(h), Some(m), Some(s)) = (two(7), two(10), two(13)) else {
        return false;
    };
    (1..=31).contains(&day) && h <= 23 && m <= 59 && s <= 59
}

const fn is_tag_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/')
}

/// Parses one line as RFC 3164 BSD syslog (heuristic; see module docs).
///
/// # Errors
///
/// [`ParseError::Empty`], [`ParseError::LineTooLong`], or
/// [`ParseError::InvalidPri`] if the line starts with `<` but the PRI is
/// malformed. Every other deviation is tolerated.
pub fn parse_rfc3164<'a>(line: &'a [u8], limits: &Limits) -> Result<Rfc3164Record<'a>, ParseError> {
    let line = prepare_line(line, limits)?;
    let mut c = Cursor::new(line);

    let (facility, severity) = if c.peek() == Some(b'<') {
        let (f, s) = parse_pri(&mut c)?;
        (Some(f), Some(s))
    } else {
        (None, None)
    };

    let mut timestamp = None;
    let mut hostname = None;
    let rest = c.rest();
    if let Some(ts) = rest.get(..BSD_TIMESTAMP_LEN) {
        if is_bsd_timestamp(ts) && rest.get(BSD_TIMESTAMP_LEN) == Some(&b' ') {
            timestamp = Some(ts);
            c.advance(BSD_TIMESTAMP_LEN + 1);
            // HOSTNAME heuristic: a printable token followed by a space that
            // does not look like `tag:` / `tag[pid]:`.
            let save = c;
            let host = c.take_until_space();
            let plausible = !host.is_empty()
                && host.len() <= MAX_HOSTNAME_LEN
                && host.iter().all(|&b| is_print_us_ascii(b))
                && !host.ends_with(b":")
                && !host.contains(&b'[');
            if plausible && c.eat(b' ') {
                hostname = Some(host);
            } else {
                c = save;
            }
        }
    }

    let mut tag = None;
    let mut proc_id = None;
    let save = c;
    let candidate = c.take_while(is_tag_byte);
    let mut matched = false;
    if !candidate.is_empty() && candidate.len() <= MAX_TAG_LEN {
        if c.eat(b'[') {
            let pid = c.take_while(|b| b != b']' && is_print_us_ascii(b));
            if !pid.is_empty() && pid.len() <= MAX_PROC_ID_LEN && c.eat(b']') {
                c.eat(b':');
                tag = Some(candidate);
                proc_id = Some(pid);
                matched = true;
            }
        } else if c.eat(b':') {
            tag = Some(candidate);
            matched = true;
        }
    }
    if matched {
        c.eat(b' ');
    } else {
        c = save;
    }

    Ok(Rfc3164Record {
        facility,
        severity,
        timestamp,
        hostname,
        tag,
        proc_id,
        message: Text::plain(c.rest()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: Limits = Limits::DEFAULT;

    #[test]
    fn rfc3164_section_5_4_style_example() {
        // Shape of the RFC 3164 §5.4 example 1 with a documentation hostname.
        let r = parse_rfc3164(
            b"<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8",
            &L,
        )
        .unwrap();
        assert_eq!(r.facility.map(Facility::code), Some(4));
        assert_eq!(r.severity, Some(Severity::Critical));
        assert_eq!(r.timestamp, Some(&b"Oct 11 22:14:15"[..]));
        assert_eq!(r.hostname, Some(&b"mymachine"[..]));
        assert_eq!(r.tag, Some(&b"su"[..]));
        assert_eq!(r.proc_id, None);
        assert_eq!(r.message.raw(), b"'su root' failed for lonvick on /dev/pts/8");
    }

    #[test]
    fn tag_with_pid_and_space_padded_day() {
        let r = parse_rfc3164(b"<13>Feb  5 01:02:03 host1 sshd[1234]: session opened", &L).unwrap();
        assert_eq!(r.timestamp, Some(&b"Feb  5 01:02:03"[..]));
        assert_eq!(r.hostname, Some(&b"host1"[..]));
        assert_eq!(r.tag, Some(&b"sshd"[..]));
        assert_eq!(r.proc_id, Some(&b"1234"[..]));
        assert_eq!(r.message.raw(), b"session opened");
    }

    #[test]
    fn missing_hostname_tag_directly_after_timestamp() {
        let r = parse_rfc3164(b"<13>Feb 05 01:02:03 cron: job done", &L).unwrap();
        assert_eq!(r.hostname, None);
        assert_eq!(r.tag, Some(&b"cron"[..]));
        assert_eq!(r.message.raw(), b"job done");
    }

    #[test]
    fn no_pri_no_timestamp_is_message_only() {
        let r = parse_rfc3164(b"just some text", &L).unwrap();
        assert_eq!(r.facility, None);
        assert_eq!(r.timestamp, None);
        assert_eq!(r.tag, None);
        assert_eq!(r.message.raw(), b"just some text");
    }

    #[test]
    fn malformed_pri_is_error() {
        assert_eq!(parse_rfc3164(b"<999>x", &L).err(), Some(ParseError::InvalidPri));
        assert_eq!(parse_rfc3164(b"<", &L).err(), Some(ParseError::InvalidPri));
    }

    #[test]
    fn bad_timestamps_fall_back_to_message() {
        for line in [
            &b"<13>Foo 11 22:14:15 host tag: m"[..],
            &b"<13>Oct 32 22:14:15 host tag: m"[..],
            &b"<13>Oct 11 24:14:15 host tag: m"[..],
            &b"<13>Oct 11 22:14:1"[..],
        ] {
            let r = parse_rfc3164(line, &L).unwrap();
            assert_eq!(r.timestamp, None, "{line:?}");
            assert_eq!(r.hostname, None);
        }
    }

    #[test]
    fn timestamp_shape() {
        assert!(is_bsd_timestamp(b"Oct 11 22:14:15"));
        assert!(is_bsd_timestamp(b"Oct  1 00:00:00"));
        assert!(!is_bsd_timestamp(b"Oct 00 00:00:00"));
        assert!(!is_bsd_timestamp(b"Oct  0 00:00:00"));
        assert!(!is_bsd_timestamp(b"oct 11 22:14:15"));
        assert!(!is_bsd_timestamp(b"Oct 11 22:14:15 "));
        assert!(!is_bsd_timestamp(b""));
    }

    #[test]
    fn unterminated_pid_is_not_a_tag() {
        let r = parse_rfc3164(b"prog[12 oops", &L).unwrap();
        assert_eq!(r.tag, None);
        assert_eq!(r.message.raw(), b"prog[12 oops");
    }
}
