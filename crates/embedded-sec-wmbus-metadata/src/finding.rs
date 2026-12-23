//! Findings.

use core::fmt;

use crate::Error;

/// Findings kept per frame or observation. More are counted in
/// [`Findings::dropped`].
pub const MAX_FINDINGS: usize = 20;

/// Severity. The values are this crate's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
}

/// Kind of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingClass {
    /// The frame breaks its format.
    Malformed,
    /// This crate cannot judge the frame. That is not a good sign or a bad one.
    NotJudged,
    /// The protection is weak or missing.
    Weak,
    /// Can be harmless.
    Advisory,
    /// The meter says this about itself.
    MeterStatement,
}

/// Codes of the findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingCode {
    /// The frame could not be read. The evidence has the error.
    FrameMalformed,
    /// A CRC is wrong. Nothing of the frame is reported.
    CrcMismatch,
    /// Stated without CRCs, but they are there. Nothing is reported.
    FramingContradicted,
    /// There are bytes behind the end of the frame. They were ignored.
    TrailingBytes,
    /// C field and CI field stand for different directions.
    DirectionConflict,

    /// The caller did not state the framing.
    FramingUnknown,
    /// The CI field is manufacturer specific or unknown.
    CiNotJudged,
    /// The security mode, or its variant, is not known well enough.
    ModeNotJudged,
    /// The extended link layer names an unknown encryption.
    LinkEncryptionNotJudged,
    /// The authentication layer names an unknown type of authentication.
    AuthenticationTypeNotJudged,
    /// A later fragment does not repeat the header with the security mode.
    FragmentNotJudged,
    /// DLMS, SML or security transfer data without encryption by the transport
    /// layer. These protocols can protect their data themselves.
    ApplicationProtectionNotJudged,

    /// Application data is in clear.
    ApplicationDataNotEncrypted,
    /// An error, alarm, selection or similar is in clear. This is the rule for
    /// application errors and allowed for alarms, but not for all of these.
    ServiceDataNotEncrypted,
    /// Some data behind the encrypted part is in clear.
    PartlyEncrypted,
    /// Mode 2, 3 or 4.
    ObsoleteMode,
    /// Encrypted, but nothing shows changes to the data.
    NoMessageAuthentication,
    /// Encrypted by the extended link layer, which has no authentication. What
    /// is inside cannot be seen.
    LinkEncryptionWithoutAuthentication,
    /// Mode 7 without the counter or the code that it needs.
    AuthenticationLayerIncomplete,
    /// The fields of the authentication layer contradict each other.
    AuthenticationLayerInconsistent,
    /// The authentication code is shorter than 8 bytes.
    ShortAuthenticationCode,
    /// The configuration field does not fit the data.
    ConfigurationInconsistent,
    /// Data that claims to be encrypted starts with `2F 2F`, the start of the
    /// clear text. By chance this happens once in 65536 frames.
    PlaintextMarkerVisible,

    /// The sender marks its address as not globally unique.
    AddressNotUnique,
    /// The sender address does not hold letters and decimal digits.
    AddressUnusual,
    /// The transport header names another device than the sender: an adapter
    /// sends for a meter.
    DataFromAnotherDevice,

    /// The meter reports low power.
    MeterReportsLowPower,
    /// The meter reports a permanent error.
    MeterReportsPermanentError,
    /// The meter reports a temporary error.
    MeterReportsTemporaryError,
    /// The meter reports an abnormal condition or alarm. This can be, but need
    /// not be, tampering.
    MeterReportsAlarm,
    /// The meter reports an application error.
    MeterReportsApplicationError,
    /// The meter sets status bits that only the manufacturer can explain.
    MeterReportsManufacturerStatus,

    /// The meter was protected better before, or better was expected.
    ProtectionWeakened,
    /// The security mode changed. The new one is not certainly weaker.
    SecurityModeChanged,
    /// Two synchronous frames have one access number and different content.
    AccessNumberReused,
    /// Two frames have one session number and different content. If the frame
    /// number is also the same, the key stream was used twice.
    SessionNumberReused,
    /// The session number, which holds a time, went back.
    SessionNumberDecreased,
    /// Two messages have one key number and message counter and different
    /// content.
    MessageCounterReused,
    /// The message counter of a key went back. A new key also starts at 0.
    MessageCounterDecreased,
    /// A number did not move for the configured count of frames.
    NumberStandsStill,
    /// Known meters were given, and this is not one of them.
    UnknownMeter,
}

impl FindingCode {
    /// Severity.
    #[must_use]
    pub const fn severity(self) -> Severity {
        match self {
            Self::TrailingBytes
            | Self::DirectionConflict
            | Self::FragmentNotJudged
            | Self::ServiceDataNotEncrypted
            | Self::AddressNotUnique
            | Self::AddressUnusual
            | Self::DataFromAnotherDevice
            | Self::MeterReportsApplicationError
            | Self::MeterReportsManufacturerStatus
            | Self::UnknownMeter => Severity::Info,

            Self::FramingUnknown
            | Self::CiNotJudged
            | Self::ModeNotJudged
            | Self::LinkEncryptionNotJudged
            | Self::AuthenticationTypeNotJudged
            | Self::ApplicationProtectionNotJudged
            | Self::AuthenticationLayerInconsistent
            | Self::ShortAuthenticationCode
            | Self::ConfigurationInconsistent
            | Self::MeterReportsLowPower
            | Self::MeterReportsTemporaryError
            | Self::SecurityModeChanged
            | Self::AccessNumberReused => Severity::Low,

            Self::FrameMalformed
            | Self::CrcMismatch
            | Self::FramingContradicted
            | Self::PartlyEncrypted
            | Self::NoMessageAuthentication
            | Self::LinkEncryptionWithoutAuthentication
            | Self::AuthenticationLayerIncomplete
            | Self::PlaintextMarkerVisible
            | Self::MeterReportsPermanentError
            | Self::MeterReportsAlarm
            | Self::SessionNumberReused
            | Self::SessionNumberDecreased
            | Self::MessageCounterReused
            | Self::MessageCounterDecreased
            | Self::NumberStandsStill => Severity::Medium,

            Self::ApplicationDataNotEncrypted
            | Self::ObsoleteMode
            | Self::ProtectionWeakened => Severity::High,
        }
    }

    /// Kind.
    #[must_use]
    pub const fn class(self) -> FindingClass {
        match self {
            Self::FrameMalformed
            | Self::CrcMismatch
            | Self::FramingContradicted
            | Self::TrailingBytes
            | Self::DirectionConflict
            | Self::AuthenticationLayerInconsistent
            | Self::ConfigurationInconsistent => FindingClass::Malformed,

            Self::FramingUnknown
            | Self::CiNotJudged
            | Self::ModeNotJudged
            | Self::LinkEncryptionNotJudged
            | Self::AuthenticationTypeNotJudged
            | Self::FragmentNotJudged
            | Self::ApplicationProtectionNotJudged => FindingClass::NotJudged,

            Self::ApplicationDataNotEncrypted
            | Self::PartlyEncrypted
            | Self::ObsoleteMode
            | Self::NoMessageAuthentication
            | Self::LinkEncryptionWithoutAuthentication
            | Self::AuthenticationLayerIncomplete
            | Self::ShortAuthenticationCode
            | Self::PlaintextMarkerVisible
            | Self::ProtectionWeakened => FindingClass::Weak,

            Self::ServiceDataNotEncrypted
            | Self::AddressNotUnique
            | Self::AddressUnusual
            | Self::DataFromAnotherDevice
            | Self::SecurityModeChanged
            | Self::AccessNumberReused
            | Self::SessionNumberReused
            | Self::SessionNumberDecreased
            | Self::MessageCounterReused
            | Self::MessageCounterDecreased
            | Self::NumberStandsStill
            | Self::UnknownMeter => FindingClass::Advisory,

            Self::MeterReportsLowPower
            | Self::MeterReportsPermanentError
            | Self::MeterReportsTemporaryError
            | Self::MeterReportsAlarm
            | Self::MeterReportsApplicationError
            | Self::MeterReportsManufacturerStatus => FindingClass::MeterStatement,
        }
    }

    /// Short text without data of the frame.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::FrameMalformed => "frame could not be read",
            Self::CrcMismatch => "wrong CRC, frame not judged",
            Self::FramingContradicted => "stated without CRCs, but CRCs are present",
            Self::TrailingBytes => "bytes behind the end of the frame",
            Self::DirectionConflict => "C field and CI field contradict each other",
            Self::FramingUnknown => "framing not stated, protection not judged",
            Self::CiNotJudged => "unknown or manufacturer specific CI field, protection not judged",
            Self::ModeNotJudged => "security mode that this crate cannot judge",
            Self::LinkEncryptionNotJudged => "unknown encryption in the extended link layer",
            Self::AuthenticationTypeNotJudged => "unknown type of authentication",
            Self::FragmentNotJudged => "later fragment, does not state the security mode",
            Self::ApplicationProtectionNotJudged => {
                "not encrypted by the transport layer, protocol can protect itself"
            }
            Self::ApplicationDataNotEncrypted => "application data is not encrypted",
            Self::ServiceDataNotEncrypted => "service data is not encrypted",
            Self::PartlyEncrypted => "only part of the data is encrypted",
            Self::ObsoleteMode => "obsolete security mode",
            Self::NoMessageAuthentication => "encrypted, but without message authentication",
            Self::LinkEncryptionWithoutAuthentication => {
                "encrypted by the link layer, which has no authentication"
            }
            Self::AuthenticationLayerIncomplete => {
                "mode 7 without the counter or the authentication code"
            }
            Self::AuthenticationLayerInconsistent => "authentication layer contradicts itself",
            Self::ShortAuthenticationCode => "authentication code shorter than 8 bytes",
            Self::ConfigurationInconsistent => "configuration field does not fit the data",
            Self::PlaintextMarkerVisible => "data stated as encrypted looks like clear text",
            Self::AddressNotUnique => "sender address is not globally unique",
            Self::AddressUnusual => "sender address has an unusual form",
            Self::DataFromAnotherDevice => "sent by an adapter for another device",
            Self::MeterReportsLowPower => "meter reports low power",
            Self::MeterReportsPermanentError => "meter reports a permanent error",
            Self::MeterReportsTemporaryError => "meter reports a temporary error",
            Self::MeterReportsAlarm => "meter reports an abnormal condition or alarm",
            Self::MeterReportsApplicationError => "meter reports an application error",
            Self::MeterReportsManufacturerStatus => "meter sets manufacturer specific status bits",
            Self::ProtectionWeakened => "protection is weaker than before or than expected",
            Self::SecurityModeChanged => "security mode changed",
            Self::AccessNumberReused => "access number used again for other content",
            Self::SessionNumberReused => "session number used again for other content",
            Self::SessionNumberDecreased => "session number went back",
            Self::MessageCounterReused => "message counter used again for other content",
            Self::MessageCounterDecreased => "message counter went back",
            Self::NumberStandsStill => "access number or counter stands still",
            Self::UnknownMeter => "meter is not in the list of known meters",
        }
    }
}

impl fmt::Display for FindingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.description())
    }
}

/// Small facts for a finding. Never data bytes, addresses or counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Evidence {
    /// Nothing more to say.
    None,
    /// The error.
    Error(Error),
    /// A raw field value: CI field, mode, status bits, length or type.
    Value(u8),
    /// A number of bytes or frames.
    Count(usize),
}

/// One finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// Code. Severity, kind and text follow from it.
    pub code: FindingCode,
    /// Evidence.
    pub evidence: Evidence,
}

impl Finding {
    /// Severity.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.code.severity()
    }

    /// Kind.
    #[must_use]
    pub const fn class(&self) -> FindingClass {
        self.code.class()
    }
}

/// List of findings with a fixed capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Findings {
    items: [Option<Finding>; MAX_FINDINGS],
    len: usize,
    dropped: usize,
}

impl Findings {
    pub(crate) const fn new() -> Self {
        Self { items: [None; MAX_FINDINGS], len: 0, dropped: 0 }
    }

    pub(crate) fn push(&mut self, code: FindingCode, evidence: Evidence) {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(Finding { code, evidence });
            self.len += 1;
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// The findings in the order in which they were made.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// Number of findings that are kept.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether there are none.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Number of findings that did not fit.
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// Whether a finding with this code is kept.
    #[must_use]
    pub fn contains(&self, code: FindingCode) -> bool {
        self.iter().any(|finding| finding.code == code)
    }

    /// The highest severity, or `None` without findings.
    #[must_use]
    pub fn worst(&self) -> Option<Severity> {
        self.iter().map(Finding::severity).max()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn full_list_counts_the_rest() {
        let mut findings = Findings::new();
        assert!(findings.is_empty());
        assert_eq!(findings.worst(), None);
        for _ in 0..MAX_FINDINGS + 2 {
            findings.push(FindingCode::TrailingBytes, Evidence::Count(1));
        }
        assert_eq!(findings.len(), MAX_FINDINGS);
        assert_eq!(findings.dropped(), 2);
        assert_eq!(findings.iter().count(), MAX_FINDINGS);
        assert_eq!(findings.worst(), Some(Severity::Info));
        assert!(!findings.contains(FindingCode::ObsoleteMode));
    }

    #[test]
    fn worst_is_the_highest() {
        let mut findings = Findings::new();
        findings.push(FindingCode::PartlyEncrypted, Evidence::None);
        findings.push(FindingCode::ObsoleteMode, Evidence::Value(2));
        findings.push(FindingCode::TrailingBytes, Evidence::None);
        assert_eq!(findings.worst(), Some(Severity::High));
        assert_eq!(FindingCode::ObsoleteMode.to_string(), "obsolete security mode");
        assert_eq!(FindingCode::CiNotJudged.class(), FindingClass::NotJudged);
    }
}
