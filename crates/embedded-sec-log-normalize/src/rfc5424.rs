//! RFC 5424 syslog line parser (§6 ABNF).

use core::fmt;

use crate::cursor::{is_print_us_ascii, Cursor};
use crate::limits::prepare_line;
use crate::severity::split_pri;
use crate::text::{Escapes, Text};
use crate::time::{parse_rfc3339, Timestamp};
use crate::{Facility, HeaderField, Limits, ParseError, Severity};

/// Maximum HOSTNAME length (RFC 5424 §6.2.4).
pub const MAX_HOSTNAME_LEN: usize = 255;
/// Maximum APP-NAME length (RFC 5424 §6.2.5).
pub const MAX_APP_NAME_LEN: usize = 48;
/// Maximum PROCID length (RFC 5424 §6.2.6).
pub const MAX_PROC_ID_LEN: usize = 128;
/// Maximum MSGID length (RFC 5424 §6.2.7).
pub const MAX_MSG_ID_LEN: usize = 32;
/// Maximum SD-NAME (SD-ID / PARAM-NAME) length (RFC 5424 §6.3).
pub const MAX_SD_NAME_LEN: usize = 32;

/// The only VERSION defined by RFC 5424 (§6.2.2, §9.1).
const RFC5424_VERSION: u16 = 1;

const BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

/// A parsed RFC 5424 record borrowing the input line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Rfc5424Record<'a> {
    /// Facility from PRI.
    pub facility: Facility,
    /// Severity from PRI.
    pub severity: Severity,
    /// VERSION. Always `1` (RFC 5424 §6.2.2) unless
    /// [`Limits::allow_unknown_rfc5424_version`] is set, in which case it may
    /// be any value in `2..=999` and the line was parsed with the version-1
    /// grammar.
    pub version: u16,
    /// TIMESTAMP, `None` for NILVALUE.
    pub timestamp: Option<Timestamp<'a>>,
    /// HOSTNAME, `None` for NILVALUE.
    pub hostname: Option<&'a [u8]>,
    /// APP-NAME, `None` for NILVALUE.
    pub app_name: Option<&'a [u8]>,
    /// PROCID, `None` for NILVALUE.
    pub proc_id: Option<&'a [u8]>,
    /// MSGID, `None` for NILVALUE.
    pub msg_id: Option<&'a [u8]>,
    /// STRUCTURED-DATA (validated).
    pub structured_data: StructuredData<'a>,
    /// MSG without the BOM, `None` if the line ends after STRUCTURED-DATA.
    pub message: Option<Text<'a>>,
    /// `true` if MSG started with the UTF-8 BOM (RFC 5424 §6.4, MSG-UTF8).
    pub has_bom: bool,
}

/// Validated STRUCTURED-DATA of one record.
///
/// `Debug` prints counts only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StructuredData<'a> {
    raw: &'a [u8],
    element_count: u16,
    param_count: u16,
    unescaped_bracket: bool,
}

impl<'a> StructuredData<'a> {
    const NIL: Self = Self {
        raw: &[],
        element_count: 0,
        param_count: 0,
        unescaped_bracket: false,
    };

    /// `true` for NILVALUE (`-`).
    #[must_use]
    pub const fn is_nil(&self) -> bool {
        self.element_count == 0
    }

    /// Raw STRUCTURED-DATA text (empty for NILVALUE).
    #[must_use]
    pub const fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// Number of SD-ELEMENTs.
    #[must_use]
    pub const fn element_count(&self) -> u16 {
        self.element_count
    }

    /// Total number of SD-PARAMs over all elements.
    #[must_use]
    pub const fn param_count(&self) -> u16 {
        self.param_count
    }

    /// `true` if at least one PARAM-VALUE contains an unescaped `]`.
    ///
    /// RFC 5424 §6.3.3 requires `]` to be escaped as `\]`; such a value was
    /// accepted leniently (the default). With
    /// [`Limits::strict_sd_param_escapes`] the line is rejected instead, so
    /// this is always `false` for records parsed in strict mode.
    #[must_use]
    pub const fn has_unescaped_bracket(&self) -> bool {
        self.unescaped_bracket
    }

    /// Iterates over the SD-ELEMENTs in order.
    #[must_use]
    pub fn elements(&self) -> SdElements<'a> {
        SdElements {
            cursor: Cursor::new(self.raw),
        }
    }
}

impl fmt::Debug for StructuredData<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StructuredData")
            .field("elements", &self.element_count)
            .field("params", &self.param_count)
            .field("unescaped_bracket", &self.unescaped_bracket)
            .finish_non_exhaustive()
    }
}

/// One SD-ELEMENT: `[SD-ID *(SP SD-PARAM)]`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SdElement<'a> {
    id: &'a [u8],
    params_raw: &'a [u8],
}

impl<'a> SdElement<'a> {
    /// SD-ID (e.g. `exampleSDID@32473`).
    #[must_use]
    pub const fn id(&self) -> &'a [u8] {
        self.id
    }

    /// Iterates over the SD-PARAMs of this element.
    #[must_use]
    pub fn params(&self) -> SdParams<'a> {
        SdParams {
            cursor: Cursor::new(self.params_raw),
        }
    }
}

impl fmt::Debug for SdElement<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SdElement")
            .field("id", &self.id)
            .field("params_len", &self.params_raw.len())
            .finish()
    }
}

/// One SD-PARAM: `PARAM-NAME="PARAM-VALUE"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SdParam<'a> {
    /// PARAM-NAME.
    pub name: &'a [u8],
    /// PARAM-VALUE with [`Escapes::SdParam`] (decode with [`Text::bytes`]).
    pub value: Text<'a>,
}

/// Iterator over validated SD-ELEMENTs.
#[derive(Clone)]
pub struct SdElements<'a> {
    cursor: Cursor<'a>,
}

impl<'a> Iterator for SdElements<'a> {
    type Item = SdElement<'a>;

    fn next(&mut self) -> Option<SdElement<'a>> {
        match next_element(&mut self.cursor) {
            Ok(Some((element, _, _))) => Some(element),
            // Input was validated at parse time; on any inconsistency, fuse.
            Ok(None) | Err(_) => {
                self.cursor.advance(usize::MAX);
                None
            }
        }
    }
}

impl fmt::Debug for SdElements<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SdElements").finish_non_exhaustive()
    }
}

/// Iterator over validated SD-PARAMs of one element.
#[derive(Clone)]
pub struct SdParams<'a> {
    cursor: Cursor<'a>,
}

impl<'a> Iterator for SdParams<'a> {
    type Item = SdParam<'a>;

    fn next(&mut self) -> Option<SdParam<'a>> {
        match next_param(&mut self.cursor) {
            Ok(Some((param, _))) => Some(param),
            Ok(None) | Err(_) => {
                self.cursor.advance(usize::MAX);
                None
            }
        }
    }
}

impl fmt::Debug for SdParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SdParams").finish_non_exhaustive()
    }
}

/// SD-NAME byte: PRINTUSASCII except `=`, SP, `]`, `"` (RFC 5424 §6.3).
const fn is_sd_name_byte(b: u8) -> bool {
    is_print_us_ascii(b) && b != b'=' && b != b']' && b != b'"'
}

fn sd_name<'a>(c: &mut Cursor<'a>) -> Result<&'a [u8], ParseError> {
    let name = c.take_while(is_sd_name_byte);
    if name.is_empty() || name.len() > MAX_SD_NAME_LEN {
        Err(ParseError::InvalidStructuredData)
    } else {
        Ok(name)
    }
}

/// Parses the next ` PARAM-NAME="value"`; `Ok(None)` at `]` or end of input.
///
/// The `bool` is `true` if the value contains an unescaped `]` (RFC 5424
/// §6.3.3 violation, tolerated here; the caller decides whether to reject).
fn next_param<'a>(c: &mut Cursor<'a>) -> Result<Option<(SdParam<'a>, bool)>, ParseError> {
    match c.peek() {
        None | Some(b']') => return Ok(None),
        Some(_) => {}
    }
    if !c.eat(b' ') {
        return Err(ParseError::InvalidStructuredData);
    }
    let name = sd_name(c)?;
    if !c.eat(b'=') || !c.eat(b'"') {
        return Err(ParseError::InvalidStructuredData);
    }
    let start = c.pos();
    let mut unescaped_bracket = false;
    // Bounded by the input length: every iteration consumes at least one byte.
    loop {
        match c.bump() {
            None => return Err(ParseError::InvalidStructuredData),
            Some(b'\\') => {
                // Skip the escaped byte (or the byte after a literal backslash;
                // either way it cannot terminate the value unless it is `"`,
                // which RFC 5424 §6.3.3 defines as escaped).
                if c.bump().is_none() {
                    return Err(ParseError::InvalidStructuredData);
                }
            }
            Some(b'"') => break,
            Some(b']') => unescaped_bracket = true,
            Some(_) => {}
        }
    }
    let end = c.pos().saturating_sub(1);
    Ok(Some((
        SdParam {
            name,
            value: Text::with_escapes(c.slice(start, end), Escapes::SdParam),
        },
        unescaped_bracket,
    )))
}

/// Parses the next `[SD-ID params]`; `Ok(None)` if the next byte is not `[`.
/// Returns the element, its parameter count and whether any of its values
/// contains an unescaped `]`.
fn next_element<'a>(
    c: &mut Cursor<'a>,
) -> Result<Option<(SdElement<'a>, u16, bool)>, ParseError> {
    if c.peek() != Some(b'[') {
        return Ok(None);
    }
    c.bump();
    let id = sd_name(c)?;
    let params_start = c.pos();
    let mut count: u16 = 0;
    let mut unescaped_bracket = false;
    while let Some((_, bracket)) = next_param(c)? {
        count = count.saturating_add(1);
        unescaped_bracket |= bracket;
    }
    let params_end = c.pos();
    if !c.eat(b']') {
        return Err(ParseError::InvalidStructuredData);
    }
    Ok(Some((
        SdElement {
            id,
            params_raw: c.slice(params_start, params_end),
        },
        count,
        unescaped_bracket,
    )))
}

fn parse_structured_data<'a>(
    c: &mut Cursor<'a>,
    limits: &Limits,
) -> Result<StructuredData<'a>, ParseError> {
    if c.peek() == Some(b'-') {
        c.bump();
        return Ok(StructuredData::NIL);
    }
    if c.peek() != Some(b'[') {
        return Err(ParseError::InvalidStructuredData);
    }
    let start = c.pos();
    let mut elements: u16 = 0;
    let mut params: u16 = 0;
    let mut unescaped_bracket = false;
    while let Some((_, n, bracket)) = next_element(c)? {
        elements = elements.saturating_add(1);
        params = params.saturating_add(n);
        if elements > limits.max_sd_elements {
            return Err(ParseError::TooManySdElements);
        }
        if params > limits.max_sd_params {
            return Err(ParseError::TooManySdParams);
        }
        if bracket {
            // RFC 5424 §6.3.3: `]` MUST be escaped inside PARAM-VALUE.
            if limits.strict_sd_param_escapes {
                return Err(ParseError::InvalidStructuredData);
            }
            unescaped_bracket = true;
        }
    }
    Ok(StructuredData {
        raw: c.slice(start, c.pos()),
        element_count: elements,
        param_count: params,
        unescaped_bracket,
    })
}

/// Parses `<PRIVAL>` (1-3 digits, 0..=191). Shared with the RFC 3164 parser.
pub(crate) fn parse_pri(c: &mut Cursor<'_>) -> Result<(Facility, Severity), ParseError> {
    if !c.eat(b'<') {
        return Err(ParseError::InvalidPri);
    }
    let digits = c.take_while(|b| b.is_ascii_digit());
    if digits.is_empty() || digits.len() > 3 || !c.eat(b'>') {
        return Err(ParseError::InvalidPri);
    }
    let mut value: u16 = 0;
    for &d in digits {
        value = value * 10 + u16::from(d - b'0');
    }
    let prival = u8::try_from(value).map_err(|_| ParseError::InvalidPri)?;
    split_pri(prival).ok_or(ParseError::InvalidPri)
}

fn parse_version(c: &mut Cursor<'_>) -> Result<u16, ParseError> {
    let digits = c.take_while(|b| b.is_ascii_digit());
    match digits.first() {
        Some(b'1'..=b'9') if digits.len() <= 3 => {}
        _ => return Err(ParseError::InvalidVersion),
    }
    let mut value: u16 = 0;
    for &d in digits {
        value = value * 10 + u16::from(d - b'0');
    }
    Ok(value)
}

/// Maximum TIME-SECFRAC digits (RFC 5424 §6.2.3).
const MAX_SECFRAC_DIGITS: usize = 6;

/// Number of fraction digits in a timestamp already validated by
/// [`parse_rfc3339`] (the `.` can only appear at byte 19).
fn secfrac_digits(ts: &[u8]) -> usize {
    match ts.get(19) {
        Some(b'.') => ts
            .get(20..)
            .map_or(0, |rest| rest.iter().take_while(|b| b.is_ascii_digit()).count()),
        _ => 0,
    }
}

fn expect_space(c: &mut Cursor<'_>) -> Result<(), ParseError> {
    if c.eat(b' ') {
        Ok(())
    } else {
        Err(ParseError::MissingSpace)
    }
}

fn header_field<'a>(
    c: &mut Cursor<'a>,
    max_len: usize,
    field: HeaderField,
) -> Result<Option<&'a [u8]>, ParseError> {
    let token = c.take_until_space();
    if token == b"-" {
        return Ok(None);
    }
    if token.is_empty()
        || token.len() > max_len
        || !token.iter().all(|&b| is_print_us_ascii(b))
    {
        return Err(ParseError::InvalidField(field));
    }
    Ok(Some(token))
}

/// Parses one RFC 5424 syslog line.
///
/// A single trailing `\n` or `\r\n` is ignored. The whole STRUCTURED-DATA is
/// validated here, so [`StructuredData::elements`] cannot fail later.
///
/// Conformance options in `limits`: a VERSION other than `1` is rejected with
/// [`ParseError::UnsupportedVersion`] unless
/// [`Limits::allow_unknown_rfc5424_version`] is set; an unescaped `]` inside a
/// PARAM-VALUE is tolerated and reported by
/// [`StructuredData::has_unescaped_bracket`] unless
/// [`Limits::strict_sd_param_escapes`] is set.
///
/// # Errors
///
/// A [`ParseError`] describing the first violation of RFC 5424 §6 or of
/// `limits`.
pub fn parse_rfc5424<'a>(line: &'a [u8], limits: &Limits) -> Result<Rfc5424Record<'a>, ParseError> {
    let line = prepare_line(line, limits)?;
    let mut c = Cursor::new(line);
    let (facility, severity) = parse_pri(&mut c)?;
    let version = parse_version(&mut c)?;
    if version != RFC5424_VERSION && !limits.allow_unknown_rfc5424_version {
        return Err(ParseError::UnsupportedVersion);
    }
    expect_space(&mut c)?;

    let ts_text = c.take_until_space();
    let timestamp = if ts_text == b"-" {
        None
    } else {
        let datetime = parse_rfc3339(ts_text)?;
        // RFC 5424 §6.2.3: TIME-SECFRAC = "." 1*6DIGIT. The shared RFC 3339
        // parser accepts up to 9 digits (for logfmt), so tighten it here.
        if secfrac_digits(ts_text) > MAX_SECFRAC_DIGITS {
            return Err(ParseError::InvalidTimestamp);
        }
        Some(Timestamp {
            text: ts_text,
            datetime,
        })
    };
    expect_space(&mut c)?;
    let hostname = header_field(&mut c, MAX_HOSTNAME_LEN, HeaderField::Hostname)?;
    expect_space(&mut c)?;
    let app_name = header_field(&mut c, MAX_APP_NAME_LEN, HeaderField::AppName)?;
    expect_space(&mut c)?;
    let proc_id = header_field(&mut c, MAX_PROC_ID_LEN, HeaderField::ProcId)?;
    expect_space(&mut c)?;
    let msg_id = header_field(&mut c, MAX_MSG_ID_LEN, HeaderField::MsgId)?;
    expect_space(&mut c)?;
    let structured_data = parse_structured_data(&mut c, limits)?;

    let (message, has_bom) = if c.is_at_end() {
        (None, false)
    } else {
        if !c.eat(b' ') {
            return Err(ParseError::InvalidStructuredData);
        }
        let rest = c.rest();
        match rest.strip_prefix(BOM) {
            Some(msg) => (Some(Text::plain(msg)), true),
            None => (Some(Text::plain(rest)), false),
        }
    };

    Ok(Rfc5424Record {
        facility,
        severity,
        version,
        timestamp,
        hostname,
        app_name,
        proc_id,
        msg_id,
        structured_data,
        message,
        has_bom,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const L: Limits = Limits::DEFAULT;

    #[test]
    fn rfc5424_example_1() {
        // RFC 5424 §6.5 Example 1 (BOM written as bytes).
        let line = b"<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - \xEF\xBB\xBF'su root' failed for lonvick on /dev/pts/8";
        let r = parse_rfc5424(line, &L).unwrap();
        assert_eq!(r.facility.code(), 4);
        assert_eq!(r.severity, Severity::Critical);
        assert_eq!(r.version, 1);
        assert_eq!(r.hostname, Some(&b"mymachine.example.com"[..]));
        assert_eq!(r.app_name, Some(&b"su"[..]));
        assert_eq!(r.proc_id, None);
        assert_eq!(r.msg_id, Some(&b"ID47"[..]));
        assert!(r.structured_data.is_nil());
        assert!(r.has_bom);
        assert_eq!(
            r.message.map(|m| m.raw()),
            Some(&b"'su root' failed for lonvick on /dev/pts/8"[..])
        );
        assert_eq!(r.timestamp.map(|t| t.datetime.unix_seconds()), Some(1_065_910_455));
    }

    #[test]
    fn rfc5424_example_2_no_bom() {
        let line = b"<165>1 2003-08-24T05:14:15.000003-07:00 192.0.2.1 myproc 8710 - - %% It's time to make the do-nuts.";
        let r = parse_rfc5424(line, &L).unwrap();
        assert_eq!(r.facility.code(), 20);
        assert_eq!(r.severity, Severity::Notice);
        assert_eq!(r.proc_id, Some(&b"8710"[..]));
        assert_eq!(r.msg_id, None);
        assert!(!r.has_bom);
        assert_eq!(
            r.message.map(|m| m.raw()),
            Some(&b"%% It's time to make the do-nuts."[..])
        );
    }

    #[test]
    fn rfc5424_example_3_and_4_structured_data() {
        let line = br#"<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"][examplePriority@32473 class="high"]"#;
        let r = parse_rfc5424(line, &L).unwrap();
        assert_eq!(r.message, None);
        assert_eq!(r.structured_data.element_count(), 2);
        assert_eq!(r.structured_data.param_count(), 4);
        let ids: Vec<&[u8]> = r.structured_data.elements().map(|e| e.id()).collect();
        assert_eq!(ids, [&b"exampleSDID@32473"[..], &b"examplePriority@32473"[..]]);
        let first = r.structured_data.elements().next().unwrap();
        let params: Vec<(&[u8], &[u8])> = first.params().map(|p| (p.name, p.value.raw())).collect();
        assert_eq!(
            params,
            [
                (&b"iut"[..], &b"3"[..]),
                (&b"eventSource"[..], &b"Application"[..]),
                (&b"eventID"[..], &b"1011"[..]),
            ]
        );
    }

    #[test]
    fn sd_value_escapes() {
        let line = br#"<13>1 - - - - - [a@1 k="x\"y\\z\]w" e=""] msg"#;
        let r = parse_rfc5424(line, &L).unwrap();
        let e = r.structured_data.elements().next().unwrap();
        let mut ps = e.params();
        let p = ps.next().unwrap();
        let decoded: Vec<u8> = p.value.bytes().collect();
        assert_eq!(decoded, br#"x"y\z]w"#.to_vec());
        let empty = ps.next().unwrap();
        assert!(empty.value.is_empty());
        assert!(ps.next().is_none());
        assert_eq!(r.message.map(|m| m.raw()), Some(&b"msg"[..]));
    }

    #[test]
    fn all_nil_minimal_line() {
        let r = parse_rfc5424(b"<0>1 - - - - - -", &L).unwrap();
        assert_eq!(r.severity, Severity::Emergency);
        assert_eq!(r.timestamp, None);
        assert_eq!(r.hostname, None);
        assert_eq!(r.message, None);
        // SP followed by empty MSG.
        let r = parse_rfc5424(b"<0>1 - - - - - - ", &L).unwrap();
        assert_eq!(r.message.map(|m| m.raw()), Some(&b""[..]));
    }

    #[test]
    fn pri_and_version_errors() {
        let cases: &[(&[u8], ParseError)] = &[
            (b"<192>1 - - - - - -", ParseError::InvalidPri),
            (b"<1000>1 - - - - - -", ParseError::InvalidPri),
            (b"<>1 - - - - - -", ParseError::InvalidPri),
            (b"34>1 - - - - - -", ParseError::InvalidPri),
            (b"<34 1 - - - - - -", ParseError::InvalidPri),
            (b"<34>0 - - - - - -", ParseError::InvalidVersion),
            (b"<34>1000 - - - - - -", ParseError::InvalidVersion),
            (b"<34> - - - - - -", ParseError::InvalidVersion),
            (b"<34>1  - - - - - -", ParseError::InvalidTimestamp),
            (b"<34>1 - - - - -", ParseError::MissingSpace),
            (b"<34>1 bogus - - - - -", ParseError::InvalidTimestamp),
            // RFC 5424 §6.2.3: at most 6 TIME-SECFRAC digits.
            (b"<34>1 2003-10-11T22:14:15.0000001Z - - - - -", ParseError::InvalidTimestamp),
        ];
        for (input, expected) in cases {
            assert_eq!(parse_rfc5424(input, &L).err(), Some(*expected), "{input:?}");
        }
    }

    #[test]
    fn unsupported_version_rejected_by_default() {
        // RFC 5424 §6.2.2 defines only VERSION 1.
        for input in [
            &b"<34>2 - - - - - -"[..],
            &b"<34>10 - - - - - -"[..],
            &b"<34>999 - - - - - -"[..],
        ] {
            assert_eq!(
                parse_rfc5424(input, &L).err(),
                Some(ParseError::UnsupportedVersion),
                "{input:?}"
            );
        }
        let allow = L.with_unknown_rfc5424_version(true);
        assert_eq!(parse_rfc5424(b"<34>2 - - - - - -", &allow).map(|r| r.version), Ok(2));
        assert_eq!(parse_rfc5424(b"<34>999 - - - - - -", &allow).map(|r| r.version), Ok(999));
        assert_eq!(parse_rfc5424(b"<34>1 - - - - - -", &allow).map(|r| r.version), Ok(1));
        // Malformed VERSION stays InvalidVersion even when unknown ones are allowed.
        assert_eq!(
            parse_rfc5424(b"<34>0 - - - - - -", &allow).err(),
            Some(ParseError::InvalidVersion)
        );
        assert_eq!(
            parse_rfc5424(b"<34>1000 - - - - - -", &allow).err(),
            Some(ParseError::InvalidVersion)
        );
        assert_eq!(
            parse_rfc5424(b"<34>01 - - - - - -", &allow).err(),
            Some(ParseError::InvalidVersion)
        );
    }

    #[test]
    fn unescaped_bracket_in_param_value() {
        let line = br#"<13>1 - - - - - [a@1 k="x]y" e="z"][b w="\]"] m"#;
        let r = parse_rfc5424(line, &L).unwrap();
        assert!(r.structured_data.has_unescaped_bracket());
        assert_eq!(r.structured_data.element_count(), 2);
        assert_eq!(r.structured_data.param_count(), 3);
        let first = r.structured_data.elements().next().unwrap();
        let value: Vec<u8> = first.params().next().unwrap().value.bytes().collect();
        assert_eq!(value, b"x]y".to_vec());
        assert_eq!(r.message.map(|m| m.raw()), Some(&b"m"[..]));

        let strict = L.with_strict_sd_param_escapes(true);
        assert_eq!(
            parse_rfc5424(line, &strict).err(),
            Some(ParseError::InvalidStructuredData)
        );
        // `\\` is an escaped backslash, so the following `]` is unescaped.
        let after_escaped_backslash = br#"<13>1 - - - - - [a k="v\\]"]"#;
        assert!(parse_rfc5424(after_escaped_backslash, &L)
            .unwrap()
            .structured_data
            .has_unescaped_bracket());
        assert_eq!(
            parse_rfc5424(after_escaped_backslash, &strict).err(),
            Some(ParseError::InvalidStructuredData)
        );
        // Escaped `]` and a backslash before an ordinary byte (RFC 5424
        // §6.3.3: kept as a literal backslash) are fine in strict mode.
        for ok in [
            &br#"<13>1 - - - - - [a k="x\]y"]"#[..],
            &br#"<13>1 - - - - - [a k="x\by"]"#[..],
            &b"<13>1 - - - - - -"[..],
        ] {
            for limits in [L, strict] {
                let r = parse_rfc5424(ok, &limits).unwrap();
                assert!(!r.structured_data.has_unescaped_bracket(), "{ok:?}");
            }
        }
    }

    #[test]
    fn header_field_limits() {
        let mut line = Vec::new();
        line.extend_from_slice(b"<34>1 - - ");
        line.extend(core::iter::repeat(b'a').take(MAX_APP_NAME_LEN));
        line.extend_from_slice(b" - - -");
        assert!(parse_rfc5424(&line, &L).is_ok());

        let mut line = Vec::new();
        line.extend_from_slice(b"<34>1 - - ");
        line.extend(core::iter::repeat(b'a').take(MAX_APP_NAME_LEN + 1));
        line.extend_from_slice(b" - - -");
        assert_eq!(
            parse_rfc5424(&line, &L).err(),
            Some(ParseError::InvalidField(HeaderField::AppName))
        );

        let mut line = Vec::new();
        line.extend_from_slice(b"<34>1 - - - - ");
        line.extend(core::iter::repeat(b'm').take(MAX_MSG_ID_LEN + 1));
        line.extend_from_slice(b" -");
        assert_eq!(
            parse_rfc5424(&line, &L).err(),
            Some(ParseError::InvalidField(HeaderField::MsgId))
        );
        // Non-PRINTUSASCII byte in hostname.
        assert_eq!(
            parse_rfc5424(b"<34>1 - h\x01st - - - -", &L).err(),
            Some(ParseError::InvalidField(HeaderField::Hostname))
        );
    }

    #[test]
    fn structured_data_errors() {
        let bad: &[&[u8]] = &[
            b"<34>1 - - - - - [",
            b"<34>1 - - - - - []",
            b"<34>1 - - - - - [id",
            b"<34>1 - - - - - [id k=\"v]",
            b"<34>1 - - - - - [id k=v]",
            b"<34>1 - - - - - [id k]",
            b"<34>1 - - - - - [id  k=\"v\"]",
            b"<34>1 - - - - - [id k=\"v\"]x",
            b"<34>1 - - - - - [id k=\"v\\",
            b"<34>1 - - - - - [i=d]",
            b"<34>1 - - - - - x",
            b"<34>1 - - - - - -x",
        ];
        for input in bad {
            assert_eq!(
                parse_rfc5424(input, &L).err(),
                Some(ParseError::InvalidStructuredData),
                "{input:?}"
            );
        }
        // SD-NAME of 33 bytes is too long; 32 is fine.
        let mut ok = Vec::new();
        ok.extend_from_slice(b"<34>1 - - - - - [");
        ok.extend(core::iter::repeat(b'n').take(MAX_SD_NAME_LEN));
        ok.push(b']');
        assert!(parse_rfc5424(&ok, &L).is_ok());
        let mut long = Vec::new();
        long.extend_from_slice(b"<34>1 - - - - - [");
        long.extend(core::iter::repeat(b'n').take(MAX_SD_NAME_LEN + 1));
        long.push(b']');
        assert_eq!(parse_rfc5424(&long, &L).err(), Some(ParseError::InvalidStructuredData));
    }

    #[test]
    fn sd_limits() {
        let limits = Limits::new(2048, 2, 2, 64);
        assert!(parse_rfc5424(b"<34>1 - - - - - [a][b]", &limits).is_ok());
        assert_eq!(
            parse_rfc5424(b"<34>1 - - - - - [a][b][c]", &limits).err(),
            Some(ParseError::TooManySdElements)
        );
        assert!(parse_rfc5424(b"<34>1 - - - - - [a x=\"1\" y=\"2\"]", &limits).is_ok());
        assert_eq!(
            parse_rfc5424(b"<34>1 - - - - - [a x=\"1\" y=\"2\"][b z=\"3\"]", &limits).err(),
            Some(ParseError::TooManySdParams)
        );
    }

    #[test]
    fn line_limits_and_crlf() {
        assert_eq!(parse_rfc5424(b"", &L).err(), Some(ParseError::Empty));
        assert!(parse_rfc5424(b"<34>1 - - - - - -\r\n", &L).is_ok());
        // Six fraction digits is the RFC 5424 maximum and is accepted.
        assert!(parse_rfc5424(b"<34>1 2003-10-11T22:14:15.000003Z - - - - -", &L).is_ok());
        let tiny = Limits::new(10, 16, 64, 64);
        assert_eq!(
            parse_rfc5424(b"<34>1 - - - - - -", &tiny).err(),
            Some(ParseError::LineTooLong)
        );
    }
}
