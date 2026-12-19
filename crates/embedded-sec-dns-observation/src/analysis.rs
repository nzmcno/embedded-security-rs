//! Policy-driven analysis of one DNS message, producing typed findings.
//!
//! Analysis never fails: parse errors become [`FindingKind::Malformed`] or
//! [`FindingKind::InvalidRdata`] findings. Thresholds are explicit fields of
//! [`Policy`]; their defaults are conservative starting points chosen by this
//! crate, not values mandated by any RFC.

use crate::entropy::label_entropy_centibits;
use crate::header::{Header, Opcode, Rcode};
use crate::message::{Entry, Limits, Message, Section};
use crate::name::Name;
use crate::record::{RData, Record, RecordType};
use crate::Error;

/// Expected message direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Direction {
    /// Either queries or responses (no QR check).
    #[default]
    Any,
    /// Only queries (QR = 0) are expected.
    Query,
    /// Only responses (QR = 1) are expected.
    Response,
}

/// Caller-supplied analysis policy. Construct with [`Policy::default`] and
/// adjust fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Policy {
    /// Reader limits.
    pub limits: Limits,
    /// Expected direction (default [`Direction::Any`]).
    pub expect: Direction,
    /// TTLs strictly below this many seconds produce [`FindingKind::LowTtl`]
    /// (default 30; 0 disables).
    pub min_ttl_secs: u32,
    /// Responses with more answers than this produce
    /// [`FindingKind::ManyAnswers`] (default 32).
    pub max_answers: u16,
    /// Names with at least this wire length produce
    /// [`FindingKind::LongName`] (default 200; above 255 disables).
    pub long_name_wire_len: usize,
    /// Labels with at least this length produce [`FindingKind::LongLabel`]
    /// (default 50; above 63 disables).
    pub long_label_len: usize,
    /// Minimum label length for the entropy heuristic (default 20; above 63
    /// disables).
    pub entropy_min_label_len: usize,
    /// Entropy threshold in centibits per octet (default 380 = 3.80 bits).
    pub entropy_threshold_centibits: u16,
    /// Check that answer owner names match the question or a CNAME chain
    /// from it (default `true`).
    pub check_answer_names: bool,
}

impl Policy {
    /// Default policy.
    pub const DEFAULT: Self = Self {
        limits: Limits::DEFAULT,
        expect: Direction::Any,
        min_ttl_secs: 30,
        max_answers: 32,
        long_name_wire_len: 200,
        long_label_len: 50,
        entropy_min_label_len: 20,
        entropy_threshold_centibits: 380,
        check_answer_names: true,
    };
}

impl Default for Policy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Finding severity, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    /// Informational / advisory heuristic.
    Info,
    /// Unusual but often legitimate.
    Low,
    /// Protocol violation or likely misconfiguration.
    Medium,
    /// Malformed input.
    High,
}

/// What was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// The message could not be read past this point; later entries were not
    /// analyzed.
    Malformed(Error),
    /// A record's rdata is invalid for its type; analysis continued.
    InvalidRdata {
        /// Record type.
        rtype: RecordType,
        /// Reason.
        error: Error,
    },
    /// Octets follow the last announced entry.
    TrailingBytes {
        /// Number of trailing octets.
        count: usize,
    },
    /// The TC (truncated) bit is set.
    TruncatedFlag,
    /// QR does not match [`Policy::expect`].
    UnexpectedDirection {
        /// Observed QR bit (`true` = response).
        response: bool,
    },
    /// The reserved Z bit is set (RFC 1035 §4.1.1 requires zero).
    ReservedZFlag,
    /// Opcode not assigned (or not known to this crate).
    UnknownOpcode(u8),
    /// Header RCODE is not NOERROR.
    ErrorRcode(Rcode),
    /// A standard query or response does not carry exactly one question.
    UnusualQuestionCount(u16),
    /// A standard query (QR = 0, opcode QUERY) has answer or authority
    /// records.
    QueryCarriesRecords,
    /// TTL below [`Policy::min_ttl_secs`].
    LowTtl {
        /// Observed TTL in seconds.
        ttl: u32,
    },
    /// TTL has the most significant bit set (RFC 2181 §8: such values are
    /// treated as zero).
    TtlHighBitSet {
        /// Raw TTL.
        ttl: u32,
    },
    /// More answers than [`Policy::max_answers`].
    ManyAnswers {
        /// ANCOUNT.
        count: u16,
    },
    /// Name at least [`Policy::long_name_wire_len`] octets long (advisory).
    LongName {
        /// Uncompressed wire length.
        wire_len: usize,
    },
    /// Label at least [`Policy::long_label_len`] octets long (advisory).
    LongLabel {
        /// Label length.
        len: usize,
    },
    /// Label whose octet entropy reaches the policy threshold. Advisory
    /// heuristic only; see [`label_entropy_centibits`].
    HighEntropyLabel {
        /// Label length.
        len: usize,
        /// Estimated entropy in centibits per octet.
        centibits: u16,
    },
    /// An answer's owner name is neither the question name nor a target of a
    /// preceding CNAME in the answer section.
    AnswerNameMismatch,
    /// More than one OPT record (RFC 6891 §6.1.1).
    MultipleOpt,
    /// OPT record outside the additional section (RFC 6891 §6.1.1).
    OptOutsideAdditional,
    /// OPT owner name is not the root (RFC 6891 §6.1.2).
    OptNameNotRoot,
    /// EDNS version other than 0.
    UnsupportedEdnsVersion(u8),
    /// EDNS UDP payload size below 512 (RFC 6891 §6.2.5 says to treat it as
    /// 512).
    SmallEdnsPayload(u16),
}

impl FindingKind {
    /// Severity assigned by this crate.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::Malformed(_) | Self::InvalidRdata { .. } => Severity::High,
            Self::TrailingBytes { .. }
            | Self::UnexpectedDirection { .. }
            | Self::AnswerNameMismatch
            | Self::MultipleOpt
            | Self::OptOutsideAdditional
            | Self::OptNameNotRoot => Severity::Medium,
            Self::TruncatedFlag
            | Self::ReservedZFlag
            | Self::UnknownOpcode(_)
            | Self::UnusualQuestionCount(_)
            | Self::QueryCarriesRecords
            | Self::LowTtl { .. }
            | Self::TtlHighBitSet { .. }
            | Self::ManyAnswers { .. }
            | Self::UnsupportedEdnsVersion(_)
            | Self::SmallEdnsPayload(_) => Severity::Low,
            Self::ErrorRcode(r) => match r {
                Rcode::NxDomain => Severity::Info,
                _ => Severity::Low,
            },
            Self::LongName { .. } | Self::LongLabel { .. } | Self::HighEntropyLabel { .. } => {
                Severity::Info
            }
        }
    }
}

/// One finding with its location.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Finding {
    /// What was observed.
    pub kind: FindingKind,
    /// Severity (from [`FindingKind::severity`]).
    pub severity: Severity,
    /// Section concerned, if any (`None` for header-level findings).
    pub section: Option<Section>,
    /// Entry index within the section, if any.
    pub index: Option<u16>,
}

impl Finding {
    /// Creates a finding with the default severity of `kind`.
    #[must_use]
    pub const fn new(kind: FindingKind, section: Option<Section>, index: Option<u16>) -> Self {
        Self {
            kind,
            severity: kind.severity(),
            section,
            index,
        }
    }
}

/// Number of entries successfully read per section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SectionCounts {
    /// Questions read.
    pub questions: u16,
    /// Answer records read.
    pub answers: u16,
    /// Authority records read.
    pub authority: u16,
    /// Additional records read.
    pub additional: u16,
}

impl SectionCounts {
    fn bump(&mut self, section: Section) {
        let c = match section {
            Section::Question => &mut self.questions,
            Section::Answer => &mut self.answers,
            Section::Authority => &mut self.authority,
            Section::Additional => &mut self.additional,
        };
        *c = c.saturating_add(1);
    }
}

/// Result of [`analyze`]: header, counts and up to `N` findings.
///
/// Findings beyond `N` are counted in [`Report::dropped`]. Memory: roughly
/// `N × size_of::<Option<Finding>>()` (estimated 24–32 bytes each) plus a
/// few words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report<const N: usize> {
    header: Option<Header>,
    counts: SectionCounts,
    findings: [Option<Finding>; N],
    len: usize,
    dropped: usize,
    malformed: bool,
}

impl<const N: usize> Report<N> {
    const fn new() -> Self {
        Self {
            header: None,
            counts: SectionCounts {
                questions: 0,
                answers: 0,
                authority: 0,
                additional: 0,
            },
            findings: [None; N],
            len: 0,
            dropped: 0,
            malformed: false,
        }
    }

    fn push(&mut self, kind: FindingKind, section: Option<Section>, index: Option<u16>) {
        if matches!(
            kind,
            FindingKind::Malformed(_) | FindingKind::InvalidRdata { .. } | FindingKind::TrailingBytes { .. }
        ) {
            self.malformed = true;
        }
        match self.findings.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(Finding::new(kind, section, index));
                self.len += 1;
            }
            None => self.dropped = self.dropped.saturating_add(1),
        }
    }

    /// Decoded header, if at least 12 octets were present.
    #[must_use]
    pub const fn header(&self) -> Option<Header> {
        self.header
    }

    /// Entries successfully read per section.
    #[must_use]
    pub const fn counts(&self) -> SectionCounts {
        self.counts
    }

    /// Stored findings in discovery order.
    pub fn findings(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.findings.iter().take(self.len).filter_map(Option::as_ref)
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` when no finding was stored or dropped.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0 && self.dropped == 0
    }

    /// Findings that did not fit into the report.
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// `false` if any malformation (including dropped ones) was found:
    /// [`FindingKind::Malformed`], [`FindingKind::InvalidRdata`] or
    /// [`FindingKind::TrailingBytes`].
    #[must_use]
    pub const fn is_well_formed(&self) -> bool {
        !self.malformed
    }

    /// Highest severity among stored findings.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings().map(|f| f.severity).max()
    }

    /// `true` if a stored finding satisfies `pred`.
    pub fn any(&self, pred: impl Fn(&FindingKind) -> bool) -> bool {
        self.findings().any(|f| pred(&f.kind))
    }
}

/// Bounded set of names that answers may legitimately be owned by: the
/// question name and CNAME targets reached from it.
const ANSWER_CHAIN_CAPACITY: usize = 8;

struct AnswerChain<'a> {
    names: [Option<Name<'a>>; ANSWER_CHAIN_CAPACITY],
    len: usize,
}

impl<'a> AnswerChain<'a> {
    const fn new() -> Self {
        Self {
            names: [None; ANSWER_CHAIN_CAPACITY],
            len: 0,
        }
    }

    fn is_active(&self) -> bool {
        self.len > 0
    }

    fn contains(&self, name: &Name<'_>) -> bool {
        self.names.iter().flatten().any(|n| n.eq_ignore_ascii_case(name))
    }

    fn add(&mut self, name: Name<'a>) {
        if self.contains(&name) {
            return;
        }
        if let Some(slot) = self.names.get_mut(self.len) {
            *slot = Some(name);
            self.len += 1;
        }
    }
}

/// Analyzes one DNS message against `policy`, storing up to `N` findings.
///
/// The answer-name check assumes the conventional ordering in which a CNAME
/// precedes the records owned by its target, and tracks at most 8 names;
/// unusual orderings or longer chains can yield advisory false positives.
#[must_use]
pub fn analyze<const N: usize>(bytes: &[u8], policy: &Policy) -> Report<N> {
    let mut report = Report::<N>::new();
    let msg = match Message::parse(bytes, policy.limits) {
        Ok(m) => m,
        Err(e) => {
            report.push(FindingKind::Malformed(e), None, None);
            return report;
        }
    };
    let header = msg.header();
    report.header = Some(header);
    check_header(&header, policy, &mut report);

    let flags = header.flags;
    let track_answers = policy.check_answer_names
        && flags.qr()
        && flags.opcode() == Opcode::Query
        && header.qdcount == 1;
    let mut chain = AnswerChain::new();
    let mut first_question: Option<Name<'_>> = None;
    let mut opt_count: u16 = 0;

    let mut entries = msg.entries();
    let mut structural_error = false;
    while let Some(item) = entries.next() {
        let entry = match item {
            Ok(entry) => entry,
            Err(e) => {
                structural_error = true;
                report.push(
                    FindingKind::Malformed(e),
                    entries.section(),
                    Some(entries.index()),
                );
                continue; // the iterator is fused after an error
            }
        };
        report.counts.bump(entry.section());
        match entry {
            Entry::Question { index, question } => {
                check_name(&question.name, policy, Section::Question, index, &mut report);
                if index == 0 {
                    first_question = Some(question.name);
                    if track_answers {
                        chain.add(question.name);
                    }
                }
            }
            Entry::Record {
                section,
                index,
                record,
            } => {
                let repeats_question = first_question
                    .as_ref()
                    .is_some_and(|q| q.eq_ignore_ascii_case(&record.name));
                if !repeats_question {
                    check_name(&record.name, policy, section, index, &mut report);
                }
                if record.rtype == RecordType::Opt {
                    opt_count = opt_count.saturating_add(1);
                    check_opt(&record, section, index, opt_count, &mut report);
                } else {
                    check_record(&record, section, index, policy, &mut report);
                    if track_answers && section == Section::Answer && chain.is_active() {
                        if chain.contains(&record.name) {
                            if let Ok(RData::Cname(target)) = record.data() {
                                chain.add(target);
                            }
                        } else {
                            report.push(FindingKind::AnswerNameMismatch, Some(section), Some(index));
                        }
                    }
                }
            }
        }
    }

    if !structural_error {
        let trailing = bytes.len().saturating_sub(entries.position());
        if trailing > 0 {
            report.push(FindingKind::TrailingBytes { count: trailing }, None, None);
        }
    }
    report
}

fn check_header<const N: usize>(h: &Header, policy: &Policy, report: &mut Report<N>) {
    let flags = h.flags;
    if flags.tc() {
        report.push(FindingKind::TruncatedFlag, None, None);
    }
    let mismatch = match policy.expect {
        Direction::Any => false,
        Direction::Query => flags.qr(),
        Direction::Response => !flags.qr(),
    };
    if mismatch {
        report.push(
            FindingKind::UnexpectedDirection {
                response: flags.qr(),
            },
            None,
            None,
        );
    }
    if flags.z() {
        report.push(FindingKind::ReservedZFlag, None, None);
    }
    let opcode = flags.opcode();
    if let Opcode::Unknown(v) = opcode {
        report.push(FindingKind::UnknownOpcode(v), None, None);
    }
    let rcode = flags.rcode();
    if rcode != Rcode::NoError {
        report.push(FindingKind::ErrorRcode(rcode), None, None);
    }
    if opcode == Opcode::Query {
        // Error responses (e.g. FORMERR) may legitimately carry no question.
        if h.qdcount != 1 && rcode == Rcode::NoError {
            report.push(FindingKind::UnusualQuestionCount(h.qdcount), None, None);
        }
        if !flags.qr() && (h.ancount > 0 || h.nscount > 0) {
            report.push(FindingKind::QueryCarriesRecords, None, None);
        }
    }
    if flags.qr() && h.ancount > policy.max_answers {
        report.push(FindingKind::ManyAnswers { count: h.ancount }, None, None);
    }
}

fn check_name<const N: usize>(
    name: &Name<'_>,
    policy: &Policy,
    section: Section,
    index: u16,
    report: &mut Report<N>,
) {
    let loc = (Some(section), Some(index));
    if name.wire_len() >= policy.long_name_wire_len {
        report.push(
            FindingKind::LongName {
                wire_len: name.wire_len(),
            },
            loc.0,
            loc.1,
        );
    }
    if name.max_label_len() >= policy.long_label_len {
        report.push(
            FindingKind::LongLabel {
                len: name.max_label_len(),
            },
            loc.0,
            loc.1,
        );
    }
    if name.max_label_len() >= policy.entropy_min_label_len {
        // Report at most one high-entropy label per name.
        for label in name.labels() {
            if label.len() < policy.entropy_min_label_len {
                continue;
            }
            let centibits = label_entropy_centibits(label);
            if centibits >= policy.entropy_threshold_centibits {
                report.push(
                    FindingKind::HighEntropyLabel {
                        len: label.len(),
                        centibits,
                    },
                    loc.0,
                    loc.1,
                );
                break;
            }
        }
    }
}

fn check_record<const N: usize>(
    record: &Record<'_>,
    section: Section,
    index: u16,
    policy: &Policy,
    report: &mut Report<N>,
) {
    let loc = (Some(section), Some(index));
    if record.ttl & 0x8000_0000 != 0 {
        report.push(FindingKind::TtlHighBitSet { ttl: record.ttl }, loc.0, loc.1);
    } else if record.ttl < policy.min_ttl_secs {
        report.push(FindingKind::LowTtl { ttl: record.ttl }, loc.0, loc.1);
    }
    if let Err(error) = record.data() {
        report.push(
            FindingKind::InvalidRdata {
                rtype: record.rtype,
                error,
            },
            loc.0,
            loc.1,
        );
    }
}

fn check_opt<const N: usize>(
    record: &Record<'_>,
    section: Section,
    index: u16,
    opt_count: u16,
    report: &mut Report<N>,
) {
    let loc = (Some(section), Some(index));
    if opt_count == 2 {
        report.push(FindingKind::MultipleOpt, loc.0, loc.1);
    }
    if section != Section::Additional {
        report.push(FindingKind::OptOutsideAdditional, loc.0, loc.1);
    }
    if !record.name.is_root() {
        report.push(FindingKind::OptNameNotRoot, loc.0, loc.1);
    }
    match record.edns() {
        Ok(Some(edns)) => {
            if edns.version != 0 {
                report.push(FindingKind::UnsupportedEdnsVersion(edns.version), loc.0, loc.1);
            }
            if edns.udp_payload_size < 512 {
                report.push(FindingKind::SmallEdnsPayload(edns.udp_payload_size), loc.0, loc.1);
            }
        }
        Ok(None) => {}
        Err(error) => report.push(
            FindingKind::InvalidRdata {
                rtype: RecordType::Opt,
                error,
            },
            loc.0,
            loc.1,
        ),
    }
}

/// RCODE distribution across many observed responses.
///
/// Counts the 4-bit header RCODE of responses (QR = 1); queries are ignored.
/// Counters saturate at `u32::MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct RcodeStats {
    counts: [u32; 16],
    total: u32,
}

impl RcodeStats {
    /// Empty statistics.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            counts: [0; 16],
            total: 0,
        }
    }

    /// Records one header. Returns `true` if it was a response and counted.
    pub fn observe(&mut self, header: &Header) -> bool {
        if !header.flags.qr() {
            return false;
        }
        let idx = usize::from(header.flags.rcode_raw());
        if let Some(c) = self.counts.get_mut(idx) {
            *c = c.saturating_add(1);
        }
        self.total = self.total.saturating_add(1);
        true
    }

    /// Responses counted with `rcode` (0 for values above 15).
    #[must_use]
    pub fn count(&self, rcode: Rcode) -> u32 {
        self.counts.get(usize::from(rcode.to_u8())).copied().unwrap_or(0)
    }

    /// Total responses counted.
    #[must_use]
    pub const fn total(&self) -> u32 {
        self.total
    }

    /// Share of responses whose RCODE is not NOERROR, in permille (0..=1000).
    #[must_use]
    pub fn error_permille(&self) -> u16 {
        if self.total == 0 {
            return 0;
        }
        let errors = u64::from(self.total.saturating_sub(self.count(Rcode::NoError)));
        let permille = errors * 1000 / u64::from(self.total);
        u16::try_from(permille).unwrap_or(1000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::Flags;

    fn header(flags: u16, qd: u16, an: u16) -> Header {
        Header {
            id: 1,
            flags: Flags(flags),
            qdcount: qd,
            ancount: an,
            nscount: 0,
            arcount: 0,
        }
    }

    #[test]
    fn report_capacity_and_dropping() {
        let mut r = Report::<1>::new();
        assert!(r.is_empty());
        r.push(FindingKind::TruncatedFlag, None, None);
        r.push(FindingKind::Malformed(Error::Truncated), None, None);
        assert_eq!(r.len(), 1);
        assert_eq!(r.dropped(), 1);
        assert!(!r.is_well_formed()); // dropped malformation still counts
        assert_eq!(r.max_severity(), Some(Severity::Low));
    }

    #[test]
    fn zero_capacity_report_never_panics() {
        let r: Report<0> = analyze(&[0u8; 3], &Policy::default());
        assert_eq!(r.len(), 0);
        assert_eq!(r.dropped(), 1);
    }

    #[test]
    fn header_checks() {
        let mut p = Policy::default();
        p.expect = Direction::Response;
        let mut r = Report::<16>::new();
        // QR=0, TC, Z, opcode 15, rcode 0, qd=2, an=1
        check_header(&header(0x7A40, 2, 1), &p, &mut r);
        assert!(r.any(|k| *k == FindingKind::TruncatedFlag));
        assert!(r.any(|k| *k == FindingKind::UnexpectedDirection { response: false }));
        assert!(r.any(|k| *k == FindingKind::ReservedZFlag));
        assert!(r.any(|k| *k == FindingKind::UnknownOpcode(15)));
        // Opcode is not QUERY, so no question-count / query-record findings.
        assert!(!r.any(|k| matches!(k, FindingKind::UnusualQuestionCount(_))));
    }

    #[test]
    fn many_answers_threshold() {
        let p = Policy::default();
        let mut r = Report::<8>::new();
        check_header(&header(0x8000, 1, 32), &p, &mut r);
        assert!(!r.any(|k| matches!(k, FindingKind::ManyAnswers { .. })));
        check_header(&header(0x8000, 1, 33), &p, &mut r);
        assert!(r.any(|k| *k == FindingKind::ManyAnswers { count: 33 }));
    }

    #[test]
    fn rcode_stats_distribution() {
        let mut s = RcodeStats::new();
        assert_eq!(s.error_permille(), 0);
        assert!(!s.observe(&header(0x0000, 1, 0))); // query ignored
        assert!(s.observe(&header(0x8000, 1, 1))); // NOERROR
        assert!(s.observe(&header(0x8003, 1, 0))); // NXDOMAIN
        assert!(s.observe(&header(0x8003, 1, 0)));
        assert!(s.observe(&header(0x8002, 1, 0))); // SERVFAIL
        assert_eq!(s.total(), 4);
        assert_eq!(s.count(Rcode::NoError), 1);
        assert_eq!(s.count(Rcode::NxDomain), 2);
        assert_eq!(s.count(Rcode::ServFail), 1);
        assert_eq!(s.count(Rcode::Unknown(200)), 0);
        assert_eq!(s.error_permille(), 750);
    }

    #[test]
    fn severity_ordering() {
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low > Severity::Info);
        assert_eq!(FindingKind::ErrorRcode(Rcode::NxDomain).severity(), Severity::Info);
        assert_eq!(FindingKind::ErrorRcode(Rcode::ServFail).severity(), Severity::Low);
    }
}
