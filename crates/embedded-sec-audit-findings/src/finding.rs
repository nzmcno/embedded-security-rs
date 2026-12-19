//! The [`Finding`] value type.

use core::cmp::Ordering;
use core::fmt;

use crate::{Category, Confidence, Error, EvidenceRef, FindingCode, Severity, Subject};

/// Maximum number of evidence references per finding.
pub const MAX_EVIDENCE: usize = 4;

/// A typed security finding.
///
/// Titles and summaries are `&'static str`: analyzers describe classes of
/// findings with fixed text, and variable, possibly sensitive data belongs in
/// the [`Subject`] (which is redacted at export) or in evidence references.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Finding {
    code: FindingCode,
    severity: Severity,
    confidence: Confidence,
    category: Category,
    title: &'static str,
    summary: &'static str,
    subject: Option<Subject>,
    // Invariant: `evidence_len <= MAX_EVIDENCE`; slots at and after
    // `evidence_len` hold `EvidenceRef::PLACEHOLDER`.
    evidence: [EvidenceRef; MAX_EVIDENCE],
    evidence_len: u8,
}

impl Finding {
    /// Creates a finding with `Confidence::Medium`, `Category::Other`, an
    /// empty summary, no subject and no evidence.
    #[must_use]
    pub const fn new(code: FindingCode, severity: Severity, title: &'static str) -> Self {
        Self {
            code,
            severity,
            confidence: Confidence::Medium,
            category: Category::Other,
            title,
            summary: "",
            subject: None,
            evidence: [EvidenceRef::PLACEHOLDER; MAX_EVIDENCE],
            evidence_len: 0,
        }
    }

    /// Sets the confidence.
    #[must_use]
    pub fn with_confidence(mut self, confidence: Confidence) -> Self {
        self.confidence = confidence;
        self
    }

    /// Sets the category.
    #[must_use]
    pub fn with_category(mut self, category: Category) -> Self {
        self.category = category;
        self
    }

    /// Sets the summary.
    #[must_use]
    pub fn with_summary(mut self, summary: &'static str) -> Self {
        self.summary = summary;
        self
    }

    /// Sets the subject.
    #[must_use]
    pub fn with_subject(mut self, subject: Subject) -> Self {
        self.subject = Some(subject);
        self
    }

    /// Adds an evidence reference (builder form).
    ///
    /// # Errors
    ///
    /// [`Error::EvidenceFull`] when [`MAX_EVIDENCE`] references are present.
    pub fn with_evidence(mut self, evidence: EvidenceRef) -> Result<Self, Error> {
        self.push_evidence(evidence)?;
        Ok(self)
    }

    /// Adds an evidence reference.
    ///
    /// # Errors
    ///
    /// [`Error::EvidenceFull`] when [`MAX_EVIDENCE`] references are present.
    pub fn push_evidence(&mut self, evidence: EvidenceRef) -> Result<(), Error> {
        let idx = usize::from(self.evidence_len);
        let slot = self.evidence.get_mut(idx).ok_or(Error::EvidenceFull)?;
        *slot = evidence;
        // idx < MAX_EVIDENCE (4), so idx + 1 fits in u8.
        self.evidence_len = self.evidence_len.saturating_add(1);
        Ok(())
    }

    /// The finding code.
    #[must_use]
    pub const fn code(&self) -> FindingCode {
        self.code
    }

    /// Severity.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    /// Confidence.
    #[must_use]
    pub const fn confidence(&self) -> Confidence {
        self.confidence
    }

    /// Category.
    #[must_use]
    pub const fn category(&self) -> Category {
        self.category
    }

    /// Title.
    #[must_use]
    pub const fn title(&self) -> &'static str {
        self.title
    }

    /// Summary (may be empty).
    #[must_use]
    pub const fn summary(&self) -> &'static str {
        self.summary
    }

    /// Subject, if any.
    #[must_use]
    pub const fn subject(&self) -> Option<&Subject> {
        self.subject.as_ref()
    }

    /// Evidence references in insertion order.
    #[must_use]
    pub fn evidence(&self) -> &[EvidenceRef] {
        self.evidence
            .get(..usize::from(self.evidence_len))
            .unwrap_or(&[])
    }

    /// `true` if both findings have the same deduplication key: equal code and
    /// either no subject on both or subjects with the same identity.
    #[must_use]
    pub fn same_key(&self, other: &Self) -> bool {
        self.code == other.code
            && match (&self.subject, &other.subject) {
                (None, None) => true,
                (Some(a), Some(b)) => a.same_identity(b),
                _ => false,
            }
    }

    /// Deterministic report order: severity descending, confidence
    /// descending, code ascending, then subject identity ascending (no
    /// subject first).
    #[must_use]
    pub fn report_order(&self, other: &Self) -> Ordering {
        other
            .severity
            .cmp(&self.severity)
            .then_with(|| other.confidence.cmp(&self.confidence))
            .then_with(|| self.code.cmp(&other.code))
            .then_with(|| match (&self.subject, &other.subject) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Less,
                (Some(_), None) => Ordering::Greater,
                (Some(a), Some(b)) => a.identity_cmp(b),
            })
    }

    /// Merges a duplicate (same key) into `self`: severity, confidence and
    /// subject sensitivity become the maximum of both, a missing pseudonym is
    /// adopted, and new evidence references are appended while room remains.
    ///
    /// Returns the number of evidence references that did not fit.
    pub(crate) fn merge_from(&mut self, other: &Self) -> u32 {
        if other.severity > self.severity {
            self.severity = other.severity;
        }
        if other.confidence > self.confidence {
            self.confidence = other.confidence;
        }
        if let (Some(mine), Some(theirs)) = (self.subject.as_mut(), other.subject.as_ref()) {
            mine.raise_sensitivity(theirs.sensitivity());
            mine.adopt_pseudonym_from(theirs);
        }
        let mut dropped: u32 = 0;
        for e in other.evidence() {
            if self.evidence().contains(e) {
                continue;
            }
            if self.push_evidence(*e).is_err() {
                dropped = dropped.saturating_add(1);
            }
        }
        dropped
    }
}

impl fmt::Debug for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Finding")
            .field("code", &self.code)
            .field("severity", &self.severity)
            .field("confidence", &self.confidence)
            .field("category", &self.category)
            .field("title", &self.title)
            .field("summary", &self.summary)
            .field("subject", &self.subject)
            .field("evidence", &self.evidence())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Sensitivity, SubjectKind};

    const CODE: FindingCode = match FindingCode::new("TEST-001") {
        Ok(c) => c,
        Err(_) => panic!("bad literal"),
    };

    fn subject() -> Subject {
        Subject::new(SubjectKind::Bssid, "02:00:00:00:00:01", Sensitivity::Personal).unwrap()
    }

    #[test]
    fn builder_defaults() {
        let f = Finding::new(CODE, Severity::Low, "t");
        assert_eq!(f.confidence(), Confidence::Medium);
        assert_eq!(f.category(), Category::Other);
        assert_eq!(f.summary(), "");
        assert!(f.subject().is_none());
        assert!(f.evidence().is_empty());
    }

    #[test]
    fn evidence_capacity() {
        let mut f = Finding::new(CODE, Severity::Low, "t");
        for i in 0..MAX_EVIDENCE {
            f.push_evidence(EvidenceRef::record(1, i as u64)).unwrap();
        }
        assert_eq!(f.evidence().len(), MAX_EVIDENCE);
        assert_eq!(
            f.push_evidence(EvidenceRef::record(1, 99)),
            Err(Error::EvidenceFull)
        );
        assert_eq!(f.evidence().len(), MAX_EVIDENCE);
        assert_eq!(f.evidence()[3], EvidenceRef::record(1, 3));
    }

    #[test]
    fn same_key_rules() {
        let a = Finding::new(CODE, Severity::Low, "t");
        let b = Finding::new(CODE, Severity::High, "other title");
        assert!(a.same_key(&b));
        let c = a.clone().with_subject(subject());
        assert!(!a.same_key(&c));
        let d = b.clone().with_subject(subject());
        assert!(c.same_key(&d));
        let other_code = Finding::new(FindingCode::new("TEST-002").unwrap(), Severity::Low, "t");
        assert!(!a.same_key(&other_code));
    }

    #[test]
    fn merge_takes_maxima_and_appends_evidence() {
        let mut a = Finding::new(CODE, Severity::Low, "t")
            .with_confidence(Confidence::High)
            .with_subject(subject())
            .with_evidence(EvidenceRef::record(1, 1))
            .unwrap();
        let b = Finding::new(CODE, Severity::Critical, "t")
            .with_confidence(Confidence::Low)
            .with_subject(
                Subject::new(SubjectKind::Bssid, "02:00:00:00:00:01", Sensitivity::Secret)
                    .unwrap()
                    .with_pseudonym("ap-1")
                    .unwrap(),
            )
            .with_evidence(EvidenceRef::record(1, 1))
            .unwrap()
            .with_evidence(EvidenceRef::record(1, 2))
            .unwrap();
        let dropped = a.merge_from(&b);
        assert_eq!(dropped, 0);
        assert_eq!(a.severity(), Severity::Critical);
        assert_eq!(a.confidence(), Confidence::High);
        let s = a.subject().unwrap();
        assert_eq!(s.sensitivity(), Sensitivity::Secret);
        assert_eq!(s.pseudonym(), Some("ap-1"));
        assert_eq!(
            a.evidence(),
            &[EvidenceRef::record(1, 1), EvidenceRef::record(1, 2)]
        );
    }

    #[test]
    fn merge_counts_dropped_evidence() {
        let mut a = Finding::new(CODE, Severity::Low, "t");
        for i in 0..MAX_EVIDENCE {
            a.push_evidence(EvidenceRef::record(1, i as u64)).unwrap();
        }
        let b = Finding::new(CODE, Severity::Low, "t")
            .with_evidence(EvidenceRef::record(2, 0))
            .unwrap()
            .with_evidence(EvidenceRef::record(2, 1))
            .unwrap();
        assert_eq!(a.merge_from(&b), 2);
    }

    #[test]
    fn report_order() {
        let hi = Finding::new(CODE, Severity::High, "t");
        let lo = Finding::new(CODE, Severity::Low, "t");
        assert_eq!(hi.report_order(&lo), Ordering::Less);
        let hi_conf = hi.clone().with_confidence(Confidence::High);
        assert_eq!(hi_conf.report_order(&hi), Ordering::Less);
        let other = Finding::new(FindingCode::new("AAA").unwrap(), Severity::High, "t");
        assert_eq!(other.report_order(&hi), Ordering::Less);
        let with_subject = hi.clone().with_subject(subject());
        assert_eq!(hi.report_order(&with_subject), Ordering::Less);
        assert_eq!(hi.report_order(&hi), Ordering::Equal);
    }

    #[test]
    fn debug_redacts_subject() {
        let f = Finding::new(CODE, Severity::Low, "t").with_subject(subject());
        let d = std::format!("{f:?}");
        assert!(!d.contains("02:00:00"));
        assert!(d.contains("TEST-001"));
    }
}
