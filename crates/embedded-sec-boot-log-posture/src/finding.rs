//! Findings with stable codes.

use core::fmt;

use crate::stage::{Confidence, Stage};

/// Ordered severity of a finding, assuming it is confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Severity {
    /// Informational.
    Info,
    /// Worth a look.
    Low,
    /// Likely posture weakness.
    Medium,
    /// A protection is reported off or ineffective.
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// Stable finding code. The printed form is `BLP-001` and so on; numbers are never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
#[repr(u8)]
pub enum FindingCode {
    /// `BLP-001`: a boot printed no Secure Boot state.
    SecureBootNotReported = 1,
    /// `BLP-002`: a boot printed no flash-encryption state.
    FlashEncryptionNotReported = 2,
    /// `BLP-003`: Secure Boot reported as not enabled or not completed.
    SecureBootReportedOff = 3,
    /// `BLP-004`: flash encryption reported as not enabled or not completed.
    FlashEncryptionReportedOff = 4,
    /// `BLP-005`: flash encryption reported in development mode.
    FlashEncryptionDevelopment = 5,
    /// `BLP-006`: eFuse emulation reported.
    VirtualEfuses = 6,
    /// `BLP-007`: an image signature was rejected.
    SignatureRejected = 7,
    /// `BLP-008`: a hardening step was reported as skipped.
    ControlLeftOpen = 8,
    /// `BLP-009`: bootloader-only security message seen after the application started.
    BootloaderClaimAfterAppStart = 9,
    /// `BLP-010`: several boot starts within a short run of lines.
    RepeatedResets = 10,
    /// `BLP-011`: watchdog, brown-out, glitch or similar reset reason.
    AbnormalReset = 11,
    /// `BLP-012`: the ROM reported download mode.
    DownloadMode = 12,
    /// `BLP-013`: OTA selection or rollback trouble, or a GPIO-triggered boot path.
    BootSelectionAnomaly = 13,
    /// `BLP-014`: the application crashed.
    PanicReported = 14,
    /// `BLP-015`: no boot start was recognised.
    NoBootObserved = 15,
    /// `BLP-016`: truncated or garbage lines, or facts that did not fit.
    CaptureDegraded = 16,
}

impl FindingCode {
    /// Every code, in numeric order.
    pub const ALL: [Self; 16] = [
        Self::SecureBootNotReported,
        Self::FlashEncryptionNotReported,
        Self::SecureBootReportedOff,
        Self::FlashEncryptionReportedOff,
        Self::FlashEncryptionDevelopment,
        Self::VirtualEfuses,
        Self::SignatureRejected,
        Self::ControlLeftOpen,
        Self::BootloaderClaimAfterAppStart,
        Self::RepeatedResets,
        Self::AbnormalReset,
        Self::DownloadMode,
        Self::BootSelectionAnomaly,
        Self::PanicReported,
        Self::NoBootObserved,
        Self::CaptureDegraded,
    ];

    /// Severity if the finding is confirmed.
    #[must_use]
    pub const fn severity(self) -> Severity {
        match self {
            Self::SecureBootReportedOff
            | Self::FlashEncryptionReportedOff
            | Self::VirtualEfuses
            | Self::SignatureRejected => Severity::High,
            Self::SecureBootNotReported
            | Self::FlashEncryptionNotReported
            | Self::FlashEncryptionDevelopment
            | Self::ControlLeftOpen
            | Self::BootloaderClaimAfterAppStart => Severity::Medium,
            Self::RepeatedResets
            | Self::AbnormalReset
            | Self::DownloadMode
            | Self::BootSelectionAnomaly
            | Self::PanicReported => Severity::Low,
            Self::NoBootObserved | Self::CaptureDegraded => Severity::Info,
        }
    }

    /// One-sentence description for reports.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::SecureBootNotReported => {
                "Secure Boot state not reported; log levels can hide it, check the eFuses"
            }
            Self::FlashEncryptionNotReported => {
                "flash encryption state not reported; log levels can hide it, check the eFuses"
            }
            Self::SecureBootReportedOff => "the log reports Secure Boot as not enabled",
            Self::FlashEncryptionReportedOff => "the log reports flash encryption as not enabled",
            Self::FlashEncryptionDevelopment => {
                "the log reports flash encryption in development mode"
            }
            Self::VirtualEfuses => {
                "the log reports emulated eFuses, which make both protections ineffective"
            }
            Self::SignatureRejected => "the log reports a rejected image signature",
            Self::ControlLeftOpen => "the log reports a skipped hardening step",
            Self::BootloaderClaimAfterAppStart => {
                "a bootloader-only security message appeared after the application started; \
                 the application may have printed it"
            }
            Self::RepeatedResets => "several boot starts within the configured number of lines",
            Self::AbnormalReset => "a watchdog, brown-out, glitch or similar reset was reported",
            Self::DownloadMode => "the ROM reported download mode",
            Self::BootSelectionAnomaly => {
                "the log reports OTA selection or rollback trouble, or a GPIO-triggered boot path"
            }
            Self::PanicReported => "the log reports an application crash",
            Self::NoBootObserved => "no boot start recognised; no conclusion about boot security",
            Self::CaptureDegraded => {
                "truncated or garbage lines, or facts beyond capacity; messages may be missing"
            }
        }
    }

    const fn slot(self) -> usize {
        (self as usize).saturating_sub(1)
    }
}

impl fmt::Display for FindingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BLP-{:03}", *self as u8)
    }
}

/// Where a finding comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Evidence {
    /// How far the text supports the finding.
    pub confidence: Confidence,
    /// Stage of the line, or the stage reached by the boot for "not reported" findings.
    pub stage: Stage,
    /// Boot number: 1 for the first boot, 0 before any boot start.
    pub boot: u16,
    /// Line number starting at 1. For "not reported" findings, where the boot began.
    pub line: u32,
}

/// One finding: a code, how often it was raised, and its strongest evidence (the first of
/// equally strong ones).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// Code.
    pub code: FindingCode,
    /// Times raised.
    pub count: u32,
    /// Strongest evidence.
    pub evidence: Evidence,
}

impl Finding {
    /// Severity if the finding is confirmed.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.code.severity()
    }
}

/// Findings of one capture, at most one entry per code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    slots: [Option<Finding>; FindingCode::ALL.len()],
}

impl Report {
    pub(crate) const fn new() -> Self {
        Self {
            slots: [None; FindingCode::ALL.len()],
        }
    }

    pub(crate) fn raise(&mut self, code: FindingCode, evidence: Evidence) {
        let Some(slot) = self.slots.get_mut(code.slot()) else {
            return;
        };
        match slot {
            Some(finding) => {
                finding.count = finding.count.saturating_add(1);
                if evidence.confidence > finding.evidence.confidence {
                    finding.evidence = evidence;
                }
            }
            None => {
                *slot = Some(Finding {
                    code,
                    count: 1,
                    evidence,
                });
            }
        }
    }

    /// Findings in code order.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> {
        self.slots.iter().flatten()
    }

    /// The finding with this code, if raised.
    #[must_use]
    pub fn get(&self, code: FindingCode) -> Option<&Finding> {
        self.slots.get(code.slot())?.as_ref()
    }

    /// Number of findings.
    #[must_use]
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// `true` without findings.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Highest severity raised.
    #[must_use]
    pub fn highest_severity(&self) -> Option<Severity> {
        self.iter().map(Finding::severity).max()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    fn evidence(confidence: Confidence, line: u32) -> Evidence {
        Evidence {
            confidence,
            stage: Stage::Rom,
            boot: 1,
            line,
        }
    }

    #[test]
    fn codes_are_dense_and_printable() {
        for (index, code) in FindingCode::ALL.iter().enumerate() {
            assert_eq!(code.slot(), index);
            assert_eq!(format!("{code}"), format!("BLP-{:03}", index + 1));
            assert!(!code.description().is_empty());
        }
    }

    #[test]
    fn absence_findings_never_claim_proof() {
        for code in [
            FindingCode::SecureBootNotReported,
            FindingCode::FlashEncryptionNotReported,
        ] {
            assert!(code.description().contains("not reported"));
            assert!(!code.description().contains("disabled"));
        }
    }

    #[test]
    fn raise_counts_and_keeps_strongest_evidence() {
        let mut report = Report::new();
        assert!(report.is_empty());
        let code = FindingCode::DownloadMode;
        report.raise(code, evidence(Confidence::Low, 5));
        report.raise(code, evidence(Confidence::Medium, 9));
        report.raise(code, evidence(Confidence::Medium, 12));
        let found = report.get(code).unwrap();
        assert_eq!(found.count, 3);
        assert_eq!(found.evidence, evidence(Confidence::Medium, 9));
        assert_eq!(report.len(), 1);
        assert_eq!(report.highest_severity(), Some(Severity::Low));
        assert!(report.get(FindingCode::VirtualEfuses).is_none());
    }
}
