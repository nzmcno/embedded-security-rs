//! Structural validation of an IE region into typed findings.

use core::fmt;

use crate::element_id::{ElementId, ExtElementId};
use crate::elements::{Element, Elements, DEFAULT_MAX_ELEMENTS};
use crate::error::Error;

/// Maximum SSID length in octets (IEEE 802.11-2020 clause 9.4.2.2).
pub const MAX_SSID_LEN: u8 = 32;

/// Severity of a structural finding.
///
/// Ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// Informational observation, not a defect.
    Info,
    /// Deviation from a recommended or customary form (e.g. element order).
    Advisory,
    /// Violation of a rule in the standard that does not break framing.
    Warning,
    /// Malformed structure (truncation, impossible length).
    Error,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Advisory => "advisory",
            Self::Warning => "warning",
            Self::Error => "error",
        })
    }
}

/// What a structural finding is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// One dangling octet at the end of the region.
    TruncatedHeader {
        /// Element ID octet that was present.
        id: ElementId,
    },
    /// An element's Length exceeds the remaining input.
    TruncatedElement {
        /// Element ID of the truncated element.
        id: ElementId,
        /// Declared body length.
        declared: u8,
        /// Octets available.
        available: u8,
    },
    /// The element budget was exhausted before the end of the input; the
    /// remainder was not examined.
    ElementBudgetExhausted {
        /// Configured limit.
        limit: u16,
    },
    /// A singleton element appeared more than once.
    DuplicateElement {
        /// The repeated element.
        id: ElementId,
    },
    /// A singleton extension element appeared more than once.
    DuplicateExtElement {
        /// The repeated extension element.
        ext_id: ExtElementId,
    },
    /// An element appeared after one that the standard orders after it.
    /// Advisory only: receivers commonly tolerate this.
    OutOfOrder {
        /// The element found out of order.
        id: ElementId,
        /// The element (with a later standard position) that preceded it.
        after: ElementId,
    },
    /// SSID body longer than [`MAX_SSID_LEN`].
    SsidTooLong {
        /// Actual SSID length.
        len: u8,
    },
    /// SSID is empty or all zero octets (hidden / cloaked network).
    HiddenSsid,
    /// DSSS Parameter Set channel outside the configured range.
    InvalidDsChannel {
        /// Advertised channel.
        channel: u8,
    },
    /// Body length violates the element's [`LengthRule`](crate::LengthRule).
    UnexpectedLength {
        /// Element concerned.
        id: ElementId,
        /// Actual body length.
        len: u8,
    },
    /// Element ID 255 with an empty body (no Element ID Extension octet).
    MissingExtensionId,
    /// A mandatory element was not present in a completely walked region.
    MissingMandatoryElement {
        /// The missing element.
        id: ElementId,
    },
}

impl FindingKind {
    /// Severity assigned to this kind by the validator.
    #[must_use]
    pub const fn severity(self) -> Severity {
        match self {
            Self::TruncatedHeader { .. }
            | Self::TruncatedElement { .. }
            | Self::SsidTooLong { .. }
            | Self::UnexpectedLength { .. }
            | Self::MissingExtensionId => Severity::Error,
            Self::ElementBudgetExhausted { .. }
            | Self::DuplicateElement { .. }
            | Self::DuplicateExtElement { .. }
            | Self::InvalidDsChannel { .. }
            | Self::MissingMandatoryElement { .. } => Severity::Warning,
            Self::OutOfOrder { .. } => Severity::Advisory,
            Self::HiddenSsid => Severity::Info,
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader { id } => write!(f, "truncated header of {id}"),
            Self::TruncatedElement {
                id,
                declared,
                available,
            } => write!(
                f,
                "{id} declares {declared} octets but only {available} remain"
            ),
            Self::ElementBudgetExhausted { limit } => {
                write!(f, "element budget of {limit} exhausted before end of input")
            }
            Self::DuplicateElement { id } => write!(f, "duplicate singleton element {id}"),
            Self::DuplicateExtElement { ext_id } => {
                write!(f, "duplicate singleton extension element {ext_id}")
            }
            Self::OutOfOrder { id, after } => {
                write!(f, "{id} appears after {after}, contrary to the standard order")
            }
            Self::SsidTooLong { len } => {
                write!(f, "SSID length {len} exceeds {MAX_SSID_LEN} octets")
            }
            Self::HiddenSsid => f.write_str("SSID is empty or all zero (hidden network)"),
            Self::InvalidDsChannel { channel } => {
                write!(f, "DSSS current channel {channel} outside the configured range")
            }
            Self::UnexpectedLength { id, len } => {
                write!(f, "{id} has unexpected body length {len}")
            }
            Self::MissingExtensionId => {
                f.write_str("element ID 255 without an Element ID Extension octet")
            }
            Self::MissingMandatoryElement { id } => {
                write!(f, "mandatory element {id} not present")
            }
        }
    }
}

/// One structural finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// What was found.
    pub kind: FindingKind,
    /// Severity (currently always `kind.severity()`).
    pub severity: Severity,
    /// Byte offset of the element header concerned, or `None` for findings
    /// about the region as a whole.
    pub offset: Option<usize>,
}

impl Finding {
    const PLACEHOLDER: Self = Self {
        kind: FindingKind::HiddenSsid,
        severity: Severity::Info,
        offset: None,
    };

    const fn new(kind: FindingKind, offset: Option<usize>) -> Self {
        Self {
            kind,
            severity: kind.severity(),
            offset,
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.severity, self.kind)?;
        if let Some(offset) = self.offset {
            write!(f, " (offset {offset})")?;
        }
        Ok(())
    }
}

/// Caller configuration for [`validate`] / [`validate_with`].
///
/// Build with [`ValidationConfig::new`] (or `Default`) and adjust fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ValidationConfig {
    /// Maximum number of elements examined (work budget).
    pub max_elements: u16,
    /// Lowest acceptable DSSS Parameter Set channel (default 1).
    pub ds_channel_min: u8,
    /// Highest acceptable DSSS Parameter Set channel (default 14, the
    /// highest 2.4 GHz channel number).
    pub ds_channel_max: u8,
    /// Emit advisory [`FindingKind::OutOfOrder`] findings.
    pub check_order: bool,
    /// Emit [`FindingKind::HiddenSsid`].
    pub report_hidden_ssid: bool,
    /// Require an SSID element (Beacon / Probe Response).
    pub require_ssid: bool,
    /// Require a Supported Rates element (non-DMG, non-S1G Beacon / Probe
    /// Response).
    pub require_supported_rates: bool,
}

impl ValidationConfig {
    /// Defaults suitable for 2.4 GHz Beacon and Probe Response bodies.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_elements: DEFAULT_MAX_ELEMENTS,
            ds_channel_min: 1,
            ds_channel_max: 14,
            check_order: true,
            report_hidden_ssid: true,
            require_ssid: true,
            require_supported_rates: true,
        }
    }
}

impl Default for ValidationConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Counters describing a validation run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct Summary {
    /// Complete elements examined.
    pub element_count: u16,
    /// Elements whose ID is [`ElementId::Unknown`].
    pub unknown_count: u16,
    /// Vendor Specific elements.
    pub vendor_count: u16,
    /// Extension (ID 255) elements.
    pub extension_count: u16,
    /// Findings emitted (saturating).
    pub finding_count: u16,
    /// Octets consumed by complete elements.
    pub bytes_walked: usize,
    /// Whether the whole region was walked without a framing error or
    /// budget exhaustion.
    pub complete: bool,
    /// Highest severity emitted, if any.
    pub highest_severity: Option<Severity>,
}

/// 256-bit membership set indexed by an octet.
struct OctetSet([u32; 8]);

impl OctetSet {
    const fn new() -> Self {
        Self([0; 8])
    }

    /// Inserts `v`; returns `true` if it was not present before.
    fn insert(&mut self, v: u8) -> bool {
        let bit = 1u32 << (v & 31);
        match self.0.get_mut(usize::from(v >> 5)) {
            Some(word) => {
                let fresh = *word & bit == 0;
                *word |= bit;
                fresh
            }
            None => false,
        }
    }
}

struct Emitter<F> {
    sink: F,
    count: u16,
    highest: Option<Severity>,
}

impl<F: FnMut(Finding)> Emitter<F> {
    fn emit(&mut self, kind: FindingKind, offset: Option<usize>) {
        let finding = Finding::new(kind, offset);
        self.count = self.count.saturating_add(1);
        self.highest = match self.highest {
            Some(h) if h >= finding.severity => Some(h),
            _ => Some(finding.severity),
        };
        (self.sink)(finding);
    }
}

struct WalkState {
    seen: OctetSet,
    seen_ext: OctetSet,
    max_rank: Option<(u8, ElementId)>,
    ssid_seen: bool,
    rates_seen: bool,
}

fn finding_from_error(err: Error) -> (FindingKind, Option<usize>) {
    match err {
        Error::TruncatedHeader { offset, id } => {
            (FindingKind::TruncatedHeader { id }, Some(offset))
        }
        Error::TruncatedBody {
            offset,
            id,
            declared,
            available,
        } => (
            FindingKind::TruncatedElement {
                id,
                declared,
                available,
            },
            Some(offset),
        ),
        Error::ElementLimit { limit } => (FindingKind::ElementBudgetExhausted { limit }, None),
    }
}

fn check_element<F: FnMut(Finding)>(
    element: &Element<'_>,
    config: &ValidationConfig,
    state: &mut WalkState,
    out: &mut Emitter<F>,
) {
    let id = element.id();
    let offset = Some(element.offset());
    let len = element.body_len();

    let first = state.seen.insert(element.raw_id());
    if id.is_singleton() && !first {
        out.emit(FindingKind::DuplicateElement { id }, offset);
    }

    if id == ElementId::Extension {
        match element.ext_id() {
            None => out.emit(FindingKind::MissingExtensionId, offset),
            Some(ext_id) => {
                let ext_first = state.seen_ext.insert(ext_id.to_u8());
                if ext_id.is_singleton() && !ext_first {
                    out.emit(FindingKind::DuplicateExtElement { ext_id }, offset);
                }
            }
        }
    }

    if !id.length_rule().accepts(len) {
        out.emit(FindingKind::UnexpectedLength { id, len }, offset);
    }

    match id {
        ElementId::Ssid => {
            state.ssid_seen = true;
            if len > MAX_SSID_LEN {
                out.emit(FindingKind::SsidTooLong { len }, offset);
            } else if config.report_hidden_ssid && element.body().iter().all(|b| *b == 0) {
                out.emit(FindingKind::HiddenSsid, offset);
            }
        }
        ElementId::SupportedRates => state.rates_seen = true,
        ElementId::DsssParameterSet => {
            if let [channel] = element.body() {
                if !(config.ds_channel_min..=config.ds_channel_max).contains(channel) {
                    out.emit(FindingKind::InvalidDsChannel { channel: *channel }, offset);
                }
            }
        }
        _ => {}
    }

    // Order is only checked on the first occurrence so that a duplicate is
    // not reported twice.
    if config.check_order && first {
        if let Some(rank) = id.order_rank() {
            match state.max_rank {
                Some((max, after)) if rank < max => {
                    out.emit(FindingKind::OutOfOrder { id, after }, offset);
                }
                _ => state.max_rank = Some((rank, id)),
            }
        }
    }
}

/// Validates an IE region, passing each finding to `sink` as it is found.
///
/// Never fails and never allocates. Work is bounded by `ies.len()` and
/// `config.max_elements`. Framing problems end the walk (one finding);
/// mandatory-element checks run only when the whole region was walked.
pub fn validate_with<F: FnMut(Finding)>(
    ies: &[u8],
    config: &ValidationConfig,
    sink: F,
) -> Summary {
    let mut out = Emitter {
        sink,
        count: 0,
        highest: None,
    };
    let mut state = WalkState {
        seen: OctetSet::new(),
        seen_ext: OctetSet::new(),
        max_rank: None,
        ssid_seen: false,
        rates_seen: false,
    };
    let mut summary = Summary::default();
    let mut iter = Elements::with_limit(ies, config.max_elements);
    let mut framing_ok = true;

    for item in iter.by_ref() {
        let element = match item {
            Ok(element) => element,
            Err(err) => {
                framing_ok = false;
                let (kind, offset) = finding_from_error(err);
                out.emit(kind, offset);
                break;
            }
        };
        summary.element_count = summary.element_count.saturating_add(1);
        match element.id() {
            ElementId::Unknown(_) => {
                summary.unknown_count = summary.unknown_count.saturating_add(1);
            }
            ElementId::VendorSpecific => {
                summary.vendor_count = summary.vendor_count.saturating_add(1);
            }
            ElementId::Extension => {
                summary.extension_count = summary.extension_count.saturating_add(1);
            }
            _ => {}
        }
        check_element(&element, config, &mut state, &mut out);
    }

    summary.bytes_walked = iter.offset();
    summary.complete = framing_ok && iter.fully_consumed();

    if summary.complete {
        if config.require_ssid && !state.ssid_seen {
            out.emit(
                FindingKind::MissingMandatoryElement {
                    id: ElementId::Ssid,
                },
                None,
            );
        }
        if config.require_supported_rates && !state.rates_seen {
            out.emit(
                FindingKind::MissingMandatoryElement {
                    id: ElementId::SupportedRates,
                },
                None,
            );
        }
    }

    summary.finding_count = out.count;
    summary.highest_severity = out.highest;
    summary
}

/// Fixed-capacity validation result holding up to `N` findings.
///
/// Findings beyond `N` are counted in [`Report::dropped`]; the
/// [`Summary`] still counts every finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report<const N: usize> {
    summary: Summary,
    findings: [Finding; N],
    len: usize,
    dropped: u16,
}

impl<const N: usize> Report<N> {
    fn empty() -> Self {
        Self {
            summary: Summary::default(),
            findings: [Finding::PLACEHOLDER; N],
            len: 0,
            dropped: 0,
        }
    }

    fn push(&mut self, finding: Finding) {
        if let Some(slot) = self.findings.get_mut(self.len) {
            *slot = finding;
            self.len = self.len.saturating_add(1);
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// Run counters.
    #[must_use]
    pub const fn summary(&self) -> &Summary {
        &self.summary
    }

    /// Stored findings, in emission order.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        self.findings.get(..self.len).unwrap_or(&[])
    }

    /// Findings that did not fit into the capacity `N` (saturating).
    #[must_use]
    pub const fn dropped(&self) -> u16 {
        self.dropped
    }

    /// Whether no finding at all was emitted.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.summary.finding_count == 0
    }

    /// Whether any emitted finding has at least `severity`.
    #[must_use]
    pub fn has_severity_at_least(&self, severity: Severity) -> bool {
        matches!(self.summary.highest_severity, Some(h) if h >= severity)
    }

    /// Whether a finding of the given kind was stored.
    #[must_use]
    pub fn contains(&self, kind: FindingKind) -> bool {
        self.findings().iter().any(|f| f.kind == kind)
    }
}

/// Validates an IE region and stores up to `N` findings.
///
/// ```rust,ignore
/// use embedded_sec_wifi_ie_analysis::{validate, ValidationConfig};
/// let report = validate::<8>(&[0x00, 0x00, 0x01, 0x01, 0x82], &ValidationConfig::new());
/// ```
#[must_use]
pub fn validate<const N: usize>(ies: &[u8], config: &ValidationConfig) -> Report<N> {
    let mut report = Report::<N>::empty();
    let summary = validate_with(ies, config, |f| report.push(f));
    report.summary = summary;
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(ies: &[u8]) -> Report<16> {
        validate::<16>(ies, &ValidationConfig::new())
    }

    // SSID "ab" + Supported Rates {0x82} + DSSS channel 6.
    const BASE: [u8; 10] = [0x00, 0x02, b'a', b'b', 0x01, 0x01, 0x82, 0x03, 0x01, 0x06];

    #[test]
    fn clean_minimal_region() {
        let r = run(&BASE);
        assert!(r.is_clean(), "{:?}", r.findings());
        assert_eq!(r.summary().element_count, 3);
        assert!(r.summary().complete);
        assert_eq!(r.summary().bytes_walked, BASE.len());
    }

    #[test]
    fn empty_region_reports_missing_mandatory() {
        let r = run(&[]);
        assert!(r.summary().complete);
        assert!(r.contains(FindingKind::MissingMandatoryElement { id: ElementId::Ssid }));
        assert!(r.contains(FindingKind::MissingMandatoryElement {
            id: ElementId::SupportedRates
        }));
    }

    #[test]
    fn mandatory_checks_can_be_disabled() {
        let mut cfg = ValidationConfig::new();
        cfg.require_ssid = false;
        cfg.require_supported_rates = false;
        assert!(validate::<4>(&[], &cfg).is_clean());
    }

    #[test]
    fn ssid_length_boundaries() {
        let mut ies = [0u8; 2 + 33];
        ies[1] = 32;
        for b in ies.iter_mut().skip(2).take(32) {
            *b = b'x';
        }
        let mut cfg = ValidationConfig::new();
        cfg.require_supported_rates = false;
        let ok = validate::<4>(&ies[..34], &cfg);
        assert!(ok.is_clean(), "{:?}", ok.findings());
        ies[1] = 33;
        ies[34] = b'x';
        let bad = validate::<4>(&ies, &cfg);
        assert!(bad.contains(FindingKind::SsidTooLong { len: 33 }));
        assert!(bad.has_severity_at_least(Severity::Error));
    }

    #[test]
    fn hidden_ssid_variants() {
        let mut cfg = ValidationConfig::new();
        cfg.require_supported_rates = false;
        assert!(validate::<4>(&[0x00, 0x00], &cfg).contains(FindingKind::HiddenSsid));
        assert!(validate::<4>(&[0x00, 0x03, 0, 0, 0], &cfg).contains(FindingKind::HiddenSsid));
        cfg.report_hidden_ssid = false;
        assert!(validate::<4>(&[0x00, 0x00], &cfg).is_clean());
    }

    #[test]
    fn ds_channel_boundaries() {
        let mut cfg = ValidationConfig::new();
        cfg.require_ssid = false;
        cfg.require_supported_rates = false;
        for (ch, bad) in [(0u8, true), (1, false), (14, false), (15, true), (255, true)] {
            let r = validate::<4>(&[0x03, 0x01, ch], &cfg);
            assert_eq!(
                r.contains(FindingKind::InvalidDsChannel { channel: ch }),
                bad,
                "channel {ch}"
            );
        }
    }

    #[test]
    fn ds_wrong_length_is_reported_without_channel_check() {
        let mut cfg = ValidationConfig::new();
        cfg.require_ssid = false;
        cfg.require_supported_rates = false;
        let r = validate::<4>(&[0x03, 0x02, 0x06, 0x06], &cfg);
        assert!(r.contains(FindingKind::UnexpectedLength {
            id: ElementId::DsssParameterSet,
            len: 2
        }));
        assert_eq!(r.summary().finding_count, 1);
    }

    #[test]
    fn duplicate_singleton_and_repeatable_vendor() {
        let mut ies = std::vec::Vec::from(BASE);
        // RSN (version 1) twice.
        ies.extend_from_slice(&[0x30, 0x02, 0x01, 0x00, 0x30, 0x02, 0x01, 0x00]);
        // Two vendor elements with a synthetic OUI: allowed.
        ies.extend_from_slice(&[0xdd, 0x03, 0x02, 0, 0, 0xdd, 0x03, 0x02, 0, 0]);
        let r = run(&ies);
        assert!(r.contains(FindingKind::DuplicateElement { id: ElementId::Rsn }));
        assert_eq!(r.summary().finding_count, 1, "{:?}", r.findings());
        assert_eq!(r.summary().vendor_count, 2);
    }

    #[test]
    fn duplicate_ext_singleton() {
        let mut ies = std::vec::Vec::from(BASE);
        ies.extend_from_slice(&[0xff, 0x01, 36, 0xff, 0x01, 36]);
        // Unknown extension IDs may repeat.
        ies.extend_from_slice(&[0xff, 0x01, 200, 0xff, 0x01, 200]);
        let r = run(&ies);
        assert!(r.contains(FindingKind::DuplicateExtElement {
            ext_id: ExtElementId::HeOperation
        }));
        assert_eq!(r.summary().finding_count, 1);
        assert_eq!(r.summary().extension_count, 4);
    }

    #[test]
    fn missing_extension_id() {
        let mut ies = std::vec::Vec::from(BASE);
        ies.extend_from_slice(&[0xff, 0x00]);
        assert!(run(&ies).contains(FindingKind::MissingExtensionId));
    }

    #[test]
    fn out_of_order_is_advisory_and_optional() {
        // DSSS before SSID.
        let ies = [0x03, 0x01, 0x06, 0x00, 0x01, b'a', 0x01, 0x01, 0x82];
        let r = run(&ies);
        assert!(r.contains(FindingKind::OutOfOrder {
            id: ElementId::Ssid,
            after: ElementId::DsssParameterSet
        }));
        assert_eq!(r.summary().highest_severity, Some(Severity::Advisory));
        let mut cfg = ValidationConfig::new();
        cfg.check_order = false;
        assert!(validate::<4>(&ies, &cfg).is_clean());
    }

    #[test]
    fn unknown_ids_are_counted_not_rejected() {
        let mut ies = std::vec::Vec::from(BASE);
        ies.extend_from_slice(&[0x02, 0x01, 0x00, 0xfe, 0x00]);
        let r = run(&ies);
        assert!(r.is_clean());
        assert_eq!(r.summary().unknown_count, 2);
    }

    #[test]
    fn truncation_stops_walk_and_skips_mandatory_checks() {
        let r = run(&[0xdd, 0x05, 0x00, 0x50]);
        assert!(!r.summary().complete);
        assert_eq!(r.summary().finding_count, 1);
        assert_eq!(
            r.findings()[0],
            Finding::new(
                FindingKind::TruncatedElement {
                    id: ElementId::VendorSpecific,
                    declared: 5,
                    available: 2
                },
                Some(0)
            )
        );
        let r = run(&[0x00]);
        assert!(r.contains(FindingKind::TruncatedHeader { id: ElementId::Ssid }));
    }

    #[test]
    fn budget_exhaustion() {
        let mut cfg = ValidationConfig::new();
        cfg.max_elements = 2;
        let r = validate::<4>(&BASE, &cfg);
        assert!(!r.summary().complete);
        assert_eq!(r.summary().element_count, 2);
        assert!(r.contains(FindingKind::ElementBudgetExhausted { limit: 2 }));
        cfg.max_elements = 3;
        assert!(validate::<4>(&BASE, &cfg).is_clean());
    }

    #[test]
    fn report_capacity_overflow_is_counted() {
        // Five duplicate RSN elements after BASE produce four findings.
        let mut ies = std::vec::Vec::from(BASE);
        for _ in 0..5 {
            ies.extend_from_slice(&[0x30, 0x02, 0x01, 0x00]);
        }
        let r = validate::<2>(&ies, &ValidationConfig::new());
        assert_eq!(r.summary().finding_count, 4);
        assert_eq!(r.findings().len(), 2);
        assert_eq!(r.dropped(), 2);
        let r0 = validate::<0>(&ies, &ValidationConfig::new());
        assert!(r0.findings().is_empty());
        assert_eq!(r0.dropped(), 4);
    }

    #[test]
    fn validate_with_streams_every_finding() {
        let mut n = 0u32;
        let s = validate_with(&[], &ValidationConfig::new(), |_| n += 1);
        assert_eq!(n, 2);
        assert_eq!(s.finding_count, 2);
    }

    #[test]
    fn octet_set_insert() {
        let mut s = OctetSet::new();
        assert!(s.insert(0));
        assert!(!s.insert(0));
        assert!(s.insert(255));
        assert!(!s.insert(255));
        assert!(s.insert(31));
        assert!(s.insert(32));
    }

    #[test]
    fn display_mentions_severity_and_offset() {
        use std::string::ToString;
        let f = Finding::new(FindingKind::SsidTooLong { len: 40 }, Some(12));
        assert_eq!(f.to_string(), "error: SSID length 40 exceeds 32 octets (offset 12)");
    }
}
