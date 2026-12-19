//! Defensive policy evaluation producing typed findings.
//!
//! Structural violations are returned as [`Error`]s by
//! [`validate_message`](crate::validate_message); this module reports content
//! that deserves review. Findings carry only codes, record indices and small
//! integers — never payload bytes, URIs or identifiers.

use core::fmt;

use crate::error::Error;
use crate::message::{records, validate_message, Limits, MessageSummary};
use crate::record::{Record, Tnf};
use crate::rtd::{parse_smart_poster, parse_text, parse_uri, SmartPosterAction};
use crate::uri::{analyze, Joined, SchemeClass};

/// Media types flagged by default: Wi-Fi Simple Configuration token (carries
/// network credentials) and Bluetooth out-of-band pairing data.
///
/// Matching records are reported; their payloads are never parsed.
pub const DEFAULT_MIME_WATCHLIST: &[&str] = &[
    "application/vnd.wfa.wsc",
    "application/vnd.bluetooth.ep.oob",
    "application/vnd.bluetooth.le.oob",
];

/// Smart Poster nesting interpreted by [`assess_message`]: records inside a
/// Smart Poster are assessed, a Smart Poster inside a Smart Poster is only
/// reported.
pub const MAX_NESTING_DEPTH: u8 = 1;

/// Caller policy for [`assess_message`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NdefPolicy<'p> {
    /// URIs longer than this (prefix + remainder) are reported.
    pub max_uri_len: usize,
    /// Report URIs whose scheme is not `https`.
    pub flag_non_https: bool,
    /// Media types (essence, case-insensitive, parameters ignored) to report.
    pub mime_watchlist: &'p [&'p str],
    /// External type names (case-insensitive) that are expected.
    pub allowed_external_types: &'p [&'p str],
    /// Report external types not in `allowed_external_types`.
    pub flag_unlisted_external: bool,
}

impl<'p> NdefPolicy<'p> {
    /// Default `max_uri_len`.
    pub const DEFAULT_MAX_URI_LEN: usize = 256;

    /// Policy with documented defaults: `max_uri_len = 256`,
    /// `flag_non_https = true`, [`DEFAULT_MIME_WATCHLIST`], no allowed
    /// external types, `flag_unlisted_external = true`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_uri_len: Self::DEFAULT_MAX_URI_LEN,
            flag_non_https: true,
            mime_watchlist: DEFAULT_MIME_WATCHLIST,
            allowed_external_types: &[],
            flag_unlisted_external: true,
        }
    }
}

impl Default for NdefPolicy<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// Finding severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Informational.
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
}

/// What kind of statement a finding makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FindingClass {
    /// Content violates the record type definition.
    Malformed,
    /// Content is legal but matches a caller policy rule.
    Policy,
    /// Content is legal; review is suggested.
    Advisory,
    /// Context only.
    Informational,
}

/// Finding kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// URI scheme is not `https` (review: cleartext or non-web action).
    UriNonHttpsScheme,
    /// URI has no `scheme:` prefix.
    UriMissingScheme,
    /// URI host is an IPv4 or bracketed IP literal.
    UriIpLiteralHost,
    /// URI authority contains userinfo (`user[:password]@`).
    UriUserinfo,
    /// URI longer than `NdefPolicy::max_uri_len`.
    UriTooLong,
    /// URI identifier code is reserved (0x24..=0xFF).
    UriUnknownPrefix {
        /// The identifier code.
        code: u8,
    },
    /// URI field is not valid UTF-8.
    UriInvalidUtf8,
    /// URI field contains ASCII control characters.
    UriControlCharacter,
    /// URI record payload or URI is empty.
    UriEmpty,
    /// Text record payload shorter than its language-code length.
    TextMalformed,
    /// Text record status reserved bit is set.
    TextReservedBitSet,
    /// Text record language code is empty or not a well-formed ASCII tag.
    TextLanguageMalformed,
    /// Text bytes are invalid for the signalled encoding.
    TextInvalidEncoding,
    /// Smart Poster declares an action.
    SmartPosterAction {
        /// The action.
        action: SmartPosterAction,
    },
    /// Smart Poster does not contain exactly one URI record.
    SmartPosterUriCount {
        /// Number of URI records found.
        count: u16,
    },
    /// Smart Poster `act` or `s` record has a wrong length.
    SmartPosterFieldMalformed,
    /// A Smart Poster nested inside a Smart Poster (not interpreted).
    NestedSmartPoster,
    /// The nested message of a Smart Poster is structurally invalid.
    NestedMessageMalformed {
        /// The structural error.
        error: Error,
    },
    /// Media type is on the caller's watchlist (payload not parsed).
    WatchlistedMimeType {
        /// Index into `NdefPolicy::mime_watchlist` (saturates at 255).
        index: u8,
    },
    /// Media type is empty, lacks `/` or contains non-printable bytes.
    MimeTypeMalformed,
    /// External type not in `NdefPolicy::allowed_external_types`.
    UnlistedExternalType,
    /// External type lacks `:` or contains non-printable bytes.
    ExternalTypeMalformed,
    /// A well-known, media, absolute-URI or external record has an empty type.
    EmptyTypeField,
    /// A chunked payload was validated structurally but not interpreted.
    ChunkedPayloadNotInterpreted,
    /// TNF Unknown record (payload type not declared).
    UnknownTnfRecord,
    /// Well-known type not interpreted by this crate.
    UnrecognizedWellKnownType,
}

impl FindingKind {
    /// Default severity.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::UriIpLiteralHost
            | Self::UriUserinfo
            | Self::UriInvalidUtf8
            | Self::UriControlCharacter
            | Self::TextInvalidEncoding
            | Self::SmartPosterUriCount { .. }
            | Self::NestedSmartPoster
            | Self::NestedMessageMalformed { .. }
            | Self::WatchlistedMimeType { .. } => Severity::Medium,
            Self::UriNonHttpsScheme
            | Self::UriMissingScheme
            | Self::UriTooLong
            | Self::UriUnknownPrefix { .. }
            | Self::UriEmpty
            | Self::TextMalformed
            | Self::TextReservedBitSet
            | Self::TextLanguageMalformed
            | Self::SmartPosterFieldMalformed
            | Self::MimeTypeMalformed
            | Self::UnlistedExternalType
            | Self::ExternalTypeMalformed
            | Self::EmptyTypeField => Severity::Low,
            Self::SmartPosterAction { .. }
            | Self::ChunkedPayloadNotInterpreted
            | Self::UnknownTnfRecord
            | Self::UnrecognizedWellKnownType => Severity::Info,
        }
    }

    /// Classification.
    #[must_use]
    pub const fn class(&self) -> FindingClass {
        match self {
            Self::UriUnknownPrefix { .. }
            | Self::UriInvalidUtf8
            | Self::UriEmpty
            | Self::TextMalformed
            | Self::TextReservedBitSet
            | Self::TextLanguageMalformed
            | Self::TextInvalidEncoding
            | Self::SmartPosterUriCount { .. }
            | Self::SmartPosterFieldMalformed
            | Self::NestedMessageMalformed { .. }
            | Self::MimeTypeMalformed
            | Self::ExternalTypeMalformed
            | Self::EmptyTypeField => FindingClass::Malformed,
            Self::UriNonHttpsScheme
            | Self::UriTooLong
            | Self::WatchlistedMimeType { .. }
            | Self::UnlistedExternalType => FindingClass::Policy,
            Self::UriMissingScheme
            | Self::UriIpLiteralHost
            | Self::UriUserinfo
            | Self::UriControlCharacter
            | Self::NestedSmartPoster => FindingClass::Advisory,
            Self::SmartPosterAction { .. }
            | Self::ChunkedPayloadNotInterpreted
            | Self::UnknownTnfRecord
            | Self::UnrecognizedWellKnownType => FindingClass::Informational,
        }
    }

    /// Stable short code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UriNonHttpsScheme => "NDEF-URI-NON-HTTPS",
            Self::UriMissingScheme => "NDEF-URI-NO-SCHEME",
            Self::UriIpLiteralHost => "NDEF-URI-IP-LITERAL",
            Self::UriUserinfo => "NDEF-URI-USERINFO",
            Self::UriTooLong => "NDEF-URI-TOO-LONG",
            Self::UriUnknownPrefix { .. } => "NDEF-URI-RFU-PREFIX",
            Self::UriInvalidUtf8 => "NDEF-URI-BAD-UTF8",
            Self::UriControlCharacter => "NDEF-URI-CONTROL-CHAR",
            Self::UriEmpty => "NDEF-URI-EMPTY",
            Self::TextMalformed => "NDEF-TEXT-MALFORMED",
            Self::TextReservedBitSet => "NDEF-TEXT-RFU-BIT",
            Self::TextLanguageMalformed => "NDEF-TEXT-BAD-LANG",
            Self::TextInvalidEncoding => "NDEF-TEXT-BAD-ENCODING",
            Self::SmartPosterAction { .. } => "NDEF-SP-ACTION",
            Self::SmartPosterUriCount { .. } => "NDEF-SP-URI-COUNT",
            Self::SmartPosterFieldMalformed => "NDEF-SP-FIELD",
            Self::NestedSmartPoster => "NDEF-SP-NESTED",
            Self::NestedMessageMalformed { .. } => "NDEF-NESTED-MALFORMED",
            Self::WatchlistedMimeType { .. } => "NDEF-MIME-WATCHLIST",
            Self::MimeTypeMalformed => "NDEF-MIME-MALFORMED",
            Self::UnlistedExternalType => "NDEF-EXT-UNLISTED",
            Self::ExternalTypeMalformed => "NDEF-EXT-MALFORMED",
            Self::EmptyTypeField => "NDEF-EMPTY-TYPE",
            Self::ChunkedPayloadNotInterpreted => "NDEF-CHUNKED",
            Self::UnknownTnfRecord => "NDEF-TNF-UNKNOWN",
            Self::UnrecognizedWellKnownType => "NDEF-WKT-UNRECOGNIZED",
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// Where a finding was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Location {
    /// Index of the top-level record.
    pub record: u16,
    /// Index of the record inside a Smart Poster's nested message, if any.
    pub nested_record: Option<u16>,
}

/// One finding. Contains no payload bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// What was found.
    pub kind: FindingKind,
    /// Where.
    pub location: Location,
}

impl Finding {
    /// Creates a finding.
    #[must_use]
    pub const fn new(kind: FindingKind, location: Location) -> Self {
        Self { kind, location }
    }

    /// Shorthand for `kind.severity()`.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.kind.severity()
    }
}

/// Fixed-capacity finding sink. Findings beyond `N` are counted in
/// [`Findings::dropped`].
///
/// RAM estimate: `N * size_of::<Option<Finding>>()` (roughly 12–16 bytes per
/// slot, depending on target layout) plus two counters.
#[derive(Debug, Clone)]
pub struct Findings<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    dropped: u32,
}

impl<const N: usize> Findings<N> {
    /// An empty sink.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            dropped: 0,
        }
    }

    /// Appends a finding; returns `false` (and counts a drop) when full.
    pub fn push(&mut self, finding: Finding) -> bool {
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(finding);
                self.len = self.len.saturating_add(1);
                true
            }
            None => {
                self.dropped = self.dropped.saturating_add(1);
                false
            }
        }
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` when nothing is stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit (saturating).
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Stored findings in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().take(self.len).filter_map(Option::as_ref)
    }

    /// `true` when a finding of exactly this kind is stored.
    #[must_use]
    pub fn contains(&self, kind: FindingKind) -> bool {
        self.iter().any(|f| f.kind == kind)
    }

    /// Highest stored severity.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.iter().map(Finding::severity).max()
    }

    /// Removes all findings and resets the drop counter.
    pub fn clear(&mut self) {
        self.items = [None; N];
        self.len = 0;
        self.dropped = 0;
    }
}

impl<const N: usize> Default for Findings<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Validates `input` as one NDEF message and appends policy findings.
///
/// Structural validation runs first ([`validate_message`]); on error nothing
/// is assessed and the error is returned. Records inside a Smart Poster are
/// assessed with depth [`MAX_NESTING_DEPTH`]; a structurally invalid nested
/// message becomes a [`FindingKind::NestedMessageMalformed`] finding.
/// Chunked payloads are not reassembled and therefore not interpreted.
///
/// # Errors
///
/// Structural errors of the top-level message.
pub fn assess_message<const N: usize>(
    input: &[u8],
    limits: &Limits,
    policy: &NdefPolicy<'_>,
    findings: &mut Findings<N>,
) -> Result<MessageSummary, Error> {
    let summary = validate_message(input, limits)?;
    let mut ctx = Ctx {
        limits,
        policy,
        findings,
    };
    ctx.assess_records(input, None)?;
    Ok(summary)
}

struct Ctx<'c, 'p, const N: usize> {
    limits: &'c Limits,
    policy: &'c NdefPolicy<'p>,
    findings: &'c mut Findings<N>,
}

impl<const N: usize> Ctx<'_, '_, N> {
    fn push(&mut self, kind: FindingKind, location: Location) {
        // A full sink is reflected in `Findings::dropped`.
        let _ = self.findings.push(Finding::new(kind, location));
    }

    /// `outer` is `None` for the top-level message and `Some(index)` for the
    /// nested message of the Smart Poster at top-level record `index`.
    fn assess_records(&mut self, input: &[u8], outer: Option<u16>) -> Result<(), Error> {
        let mut in_chunk = false;
        let mut index = 0_u16;
        for record in records(input, self.limits) {
            let record = record?;
            let location = match outer {
                None => Location {
                    record: index,
                    nested_record: None,
                },
                Some(outer_index) => Location {
                    record: outer_index,
                    nested_record: Some(index),
                },
            };
            index = index.saturating_add(1);
            let continuation = in_chunk;
            in_chunk = record.header().cf();
            if continuation {
                continue;
            }
            if record.header().cf() {
                self.push(FindingKind::ChunkedPayloadNotInterpreted, location);
                continue;
            }
            self.assess_record(&record, location, outer.is_some());
        }
        Ok(())
    }

    fn assess_record(&mut self, record: &Record<'_>, location: Location, nested: bool) {
        let ty = record.type_field();
        match record.tnf() {
            Tnf::Empty | Tnf::Unchanged | Tnf::Reserved => {}
            Tnf::Unknown => self.push(FindingKind::UnknownTnfRecord, location),
            Tnf::WellKnown => {
                if ty.is_empty() {
                    self.push(FindingKind::EmptyTypeField, location);
                    return;
                }
                match ty {
                    b"U" => self.assess_uri_record(record.payload(), location),
                    b"T" => self.assess_text_record(record.payload(), location),
                    b"Sp" => {
                        if nested {
                            self.push(FindingKind::NestedSmartPoster, location);
                        } else {
                            self.assess_smart_poster(record.payload(), location);
                        }
                    }
                    // Smart Poster local types; summarised by assess_smart_poster.
                    b"act" | b"s" | b"t" if nested => {}
                    _ => self.push(FindingKind::UnrecognizedWellKnownType, location),
                }
            }
            Tnf::MediaType => self.assess_media_type(ty, location),
            Tnf::AbsoluteUri => {
                if ty.is_empty() {
                    self.push(FindingKind::EmptyTypeField, location);
                } else {
                    self.assess_uri(&[], ty, location);
                }
            }
            Tnf::External => self.assess_external_type(ty, location),
        }
    }

    fn assess_uri_record(&mut self, payload: &[u8], location: Location) {
        let Ok(uri) = parse_uri(payload) else {
            self.push(FindingKind::UriEmpty, location);
            return;
        };
        let prefix = match uri.prefix() {
            Some(prefix) => prefix,
            None => {
                self.push(
                    FindingKind::UriUnknownPrefix {
                        code: uri.prefix_code(),
                    },
                    location,
                );
                ""
            }
        };
        self.assess_uri(prefix.as_bytes(), uri.remainder(), location);
    }

    fn assess_uri(&mut self, prefix: &[u8], remainder: &[u8], location: Location) {
        let joined = Joined::new(prefix, remainder);
        let total = joined.len();
        if total == 0 {
            self.push(FindingKind::UriEmpty, location);
            return;
        }
        if total > self.policy.max_uri_len {
            self.push(FindingKind::UriTooLong, location);
        }
        if core::str::from_utf8(remainder).is_err() {
            self.push(FindingKind::UriInvalidUtf8, location);
        }
        if remainder.iter().any(|&b| b < 0x20 || b == 0x7F) {
            self.push(FindingKind::UriControlCharacter, location);
        }
        let facts = analyze(&joined);
        match facts.scheme {
            SchemeClass::Https => {}
            SchemeClass::Other => {
                if self.policy.flag_non_https {
                    self.push(FindingKind::UriNonHttpsScheme, location);
                }
            }
            SchemeClass::Missing => self.push(FindingKind::UriMissingScheme, location),
        }
        if facts.userinfo {
            self.push(FindingKind::UriUserinfo, location);
        }
        if facts.ip_literal_host {
            self.push(FindingKind::UriIpLiteralHost, location);
        }
    }

    fn assess_text_record(&mut self, payload: &[u8], location: Location) {
        let Ok(text) = parse_text(payload) else {
            self.push(FindingKind::TextMalformed, location);
            return;
        };
        if text.reserved_bit_set() {
            self.push(FindingKind::TextReservedBitSet, location);
        }
        if !text.language_is_well_formed() {
            self.push(FindingKind::TextLanguageMalformed, location);
        }
        if !text.is_text_encoding_valid() {
            self.push(FindingKind::TextInvalidEncoding, location);
        }
    }

    fn assess_smart_poster(&mut self, payload: &[u8], location: Location) {
        match parse_smart_poster(payload, self.limits) {
            Err(error) => {
                self.push(FindingKind::NestedMessageMalformed { error }, location);
                return;
            }
            Ok(sp) => {
                if sp.uri_count != 1 {
                    self.push(
                        FindingKind::SmartPosterUriCount {
                            count: sp.uri_count,
                        },
                        location,
                    );
                }
                if let Some(action) = sp.action {
                    self.push(FindingKind::SmartPosterAction { action }, location);
                }
                if sp.malformed_fields > 0 {
                    self.push(FindingKind::SmartPosterFieldMalformed, location);
                }
            }
        }
        // Depth-limited: nested records are assessed with `nested = true`,
        // which never re-enters this function.
        if let Err(error) = self.assess_records(payload, Some(location.record)) {
            self.push(FindingKind::NestedMessageMalformed { error }, location);
        }
    }

    fn assess_media_type(&mut self, ty: &[u8], location: Location) {
        if ty.is_empty() {
            self.push(FindingKind::EmptyTypeField, location);
            return;
        }
        let essence = media_type_essence(ty);
        let well_formed = !essence.is_empty()
            && essence.contains(&b'/')
            && essence.iter().all(|b| (0x21..=0x7E).contains(b));
        if !well_formed {
            self.push(FindingKind::MimeTypeMalformed, location);
        }
        let watch = self
            .policy
            .mime_watchlist
            .iter()
            .position(|entry| essence.eq_ignore_ascii_case(entry.as_bytes()));
        if let Some(index) = watch {
            let index = u8::try_from(index).unwrap_or(u8::MAX);
            self.push(FindingKind::WatchlistedMimeType { index }, location);
        }
    }

    fn assess_external_type(&mut self, ty: &[u8], location: Location) {
        if ty.is_empty() {
            self.push(FindingKind::EmptyTypeField, location);
            return;
        }
        if !ty.contains(&b':') || !ty.iter().all(|b| (0x21..=0x7E).contains(b)) {
            self.push(FindingKind::ExternalTypeMalformed, location);
        }
        if self.policy.flag_unlisted_external
            && !self
                .policy
                .allowed_external_types
                .iter()
                .any(|allowed| allowed.as_bytes().eq_ignore_ascii_case(ty))
        {
            self.push(FindingKind::UnlistedExternalType, location);
        }
    }
}

/// Media type without parameters (text before `;`), ASCII-whitespace trimmed.
fn media_type_essence(ty: &[u8]) -> &[u8] {
    let end = ty.iter().position(|&b| b == b';').unwrap_or(ty.len());
    ty.get(..end).unwrap_or(ty).trim_ascii()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn essence_strips_parameters() {
        assert_eq!(media_type_essence(b"text/plain; charset=utf-8"), b"text/plain");
        assert_eq!(media_type_essence(b" a/b "), b"a/b");
        assert_eq!(media_type_essence(b";"), b"");
    }

    #[test]
    fn findings_capacity_and_drop() {
        let mut f: Findings<2> = Findings::new();
        let loc = Location {
            record: 0,
            nested_record: None,
        };
        assert!(f.push(Finding::new(FindingKind::UriEmpty, loc)));
        assert!(f.push(Finding::new(FindingKind::UriTooLong, loc)));
        assert!(!f.push(Finding::new(FindingKind::UriUserinfo, loc)));
        assert_eq!(f.len(), 2);
        assert_eq!(f.dropped(), 1);
        assert!(f.contains(FindingKind::UriTooLong));
        assert!(!f.contains(FindingKind::UriUserinfo));
        assert_eq!(f.max_severity(), Some(Severity::Low));
        f.clear();
        assert!(f.is_empty());
        assert_eq!(f.dropped(), 0);
    }

    #[test]
    fn zero_capacity_sink() {
        let mut f: Findings<0> = Findings::new();
        let loc = Location {
            record: 0,
            nested_record: None,
        };
        assert!(!f.push(Finding::new(FindingKind::UriEmpty, loc)));
        assert_eq!(f.dropped(), 1);
        assert_eq!(f.max_severity(), None);
    }

    #[test]
    fn codes_are_unique_for_sampled_kinds() {
        let kinds = [
            FindingKind::UriNonHttpsScheme,
            FindingKind::UriIpLiteralHost,
            FindingKind::WatchlistedMimeType { index: 0 },
            FindingKind::NestedSmartPoster,
            FindingKind::UnlistedExternalType,
        ];
        for (i, a) in kinds.iter().enumerate() {
            for b in kinds.iter().skip(i + 1) {
                assert_ne!(a.code(), b.code());
            }
        }
    }

    #[test]
    fn policy_defaults() {
        let p = NdefPolicy::new();
        assert_eq!(p.max_uri_len, 256);
        assert!(p.flag_non_https);
        assert_eq!(p.mime_watchlist, DEFAULT_MIME_WATCHLIST);
        assert!(p.allowed_external_types.is_empty());
    }
}
