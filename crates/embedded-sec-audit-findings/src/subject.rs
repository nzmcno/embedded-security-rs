//! Finding subjects with explicit sensitivity and export-time redaction.

use core::cmp::Ordering;
use core::fmt::{self, Write as _};

use crate::{BoundedText, Error};

/// Maximum subject value length in bytes.
pub const MAX_SUBJECT_LEN: usize = 64;
/// Maximum caller-supplied pseudonym length in bytes.
pub const MAX_PSEUDONYM_LEN: usize = 32;

/// What kind of identifier a subject value is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[non_exhaustive]
pub enum SubjectKind {
    /// IEEE EUI-48 MAC address text.
    MacAddress,
    /// Bluetooth device address text.
    BleAddress,
    /// Wi-Fi BSSID text.
    Bssid,
    /// Wi-Fi SSID text.
    Ssid,
    /// IPv4 address text.
    Ipv4,
    /// IPv6 address text.
    Ipv6,
    /// DNS host name.
    Hostname,
    /// Device serial number.
    SerialNumber,
    /// Analysed artifact identifier (file name, image id).
    Artifact,
    /// Anything else.
    Other,
}

impl SubjectKind {
    /// Stable snake_case name used in exports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MacAddress => "mac_address",
            Self::BleAddress => "ble_address",
            Self::Bssid => "bssid",
            Self::Ssid => "ssid",
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::Hostname => "hostname",
            Self::SerialNumber => "serial_number",
            Self::Artifact => "artifact",
            Self::Other => "other",
        }
    }
}

/// Sensitivity of a subject value, ordered from least to most sensitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
pub enum Sensitivity {
    /// Safe to publish (e.g. a firmware image name).
    Public,
    /// Internal to the assessment team.
    Internal,
    /// Personal data (device identifiers, addresses, SSIDs, host names).
    Personal,
    /// Secret material. Never exported in full or masked form.
    Secret,
}

impl Sensitivity {
    /// Stable lowercase name used in exports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Internal => "internal",
            Self::Personal => "personal",
            Self::Secret => "secret",
        }
    }
}

/// How a subject value is rendered at export time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
pub enum RedactionMode {
    /// The value is exported unchanged.
    Full,
    /// A short prefix is kept; other characters become `*` (separators
    /// `:` `-` `.` `_` `/` are kept). Length and shape remain visible.
    Masked,
    /// The caller-supplied pseudonym replaces the value. Without a pseudonym
    /// the value is omitted (fail-closed).
    Pseudonymized,
    /// No value is exported.
    Omitted,
}

impl RedactionMode {
    /// Stable lowercase name used in exports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Masked => "masked",
            Self::Pseudonymized => "pseudonymized",
            Self::Omitted => "omitted",
        }
    }
}

/// Export-time mapping from [`Sensitivity`] to [`RedactionMode`].
///
/// Regardless of configuration, `Secret` values are never exported in
/// `Full` or `Masked` form (they are downgraded to `Omitted`), and
/// `Pseudonymized` without a pseudonym becomes `Omitted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RedactionPolicy {
    /// Mode for [`Sensitivity::Public`].
    pub public: RedactionMode,
    /// Mode for [`Sensitivity::Internal`].
    pub internal: RedactionMode,
    /// Mode for [`Sensitivity::Personal`].
    pub personal: RedactionMode,
    /// Mode for [`Sensitivity::Secret`].
    pub secret: RedactionMode,
    /// Maximum number of leading characters kept by `Masked`. The effective
    /// number is `min(mask_keep, char_count / 2)` so at most half of a value
    /// is ever revealed.
    pub mask_keep: u8,
}

impl RedactionPolicy {
    /// Privacy-preserving default: public in full, internal and personal
    /// masked (keeping up to 8 leading characters), secret omitted.
    pub const PRIVACY_DEFAULT: Self = Self {
        public: RedactionMode::Full,
        internal: RedactionMode::Masked,
        personal: RedactionMode::Masked,
        secret: RedactionMode::Omitted,
        mask_keep: 8,
    };

    /// Strict: only public values are exported; everything else is omitted.
    pub const STRICT: Self = Self {
        public: RedactionMode::Full,
        internal: RedactionMode::Omitted,
        personal: RedactionMode::Omitted,
        secret: RedactionMode::Omitted,
        mask_keep: 0,
    };

    /// Pseudonymize everything that is not public.
    pub const PSEUDONYMIZE: Self = Self {
        public: RedactionMode::Full,
        internal: RedactionMode::Pseudonymized,
        personal: RedactionMode::Pseudonymized,
        secret: RedactionMode::Pseudonymized,
        mask_keep: 0,
    };

    /// The configured mode for a sensitivity (before fail-closed adjustments).
    #[must_use]
    pub const fn configured_mode(&self, sensitivity: Sensitivity) -> RedactionMode {
        match sensitivity {
            Sensitivity::Public => self.public,
            Sensitivity::Internal => self.internal,
            Sensitivity::Personal => self.personal,
            Sensitivity::Secret => self.secret,
        }
    }

    /// The mode actually applied to `subject`, after fail-closed adjustments.
    #[must_use]
    pub fn effective_mode(&self, subject: &Subject) -> RedactionMode {
        let mode = self.configured_mode(subject.sensitivity);
        let mode = match (subject.sensitivity, mode) {
            (Sensitivity::Secret, RedactionMode::Full | RedactionMode::Masked) => {
                RedactionMode::Omitted
            }
            (_, m) => m,
        };
        if mode == RedactionMode::Pseudonymized && subject.pseudonym.is_none() {
            RedactionMode::Omitted
        } else {
            mode
        }
    }
}

impl Default for RedactionPolicy {
    fn default() -> Self {
        Self::PRIVACY_DEFAULT
    }
}

/// The entity a finding is about, with explicit sensitivity.
///
/// `Debug` never prints the value or pseudonym. Use [`Subject::redacted`] to
/// render it under a [`RedactionPolicy`].
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Subject {
    kind: SubjectKind,
    sensitivity: Sensitivity,
    value: BoundedText<MAX_SUBJECT_LEN>,
    pseudonym: Option<BoundedText<MAX_PSEUDONYM_LEN>>,
}

impl Subject {
    /// Creates a subject.
    ///
    /// # Errors
    ///
    /// [`Error::EmptySubject`] for an empty value, [`Error::TextTooLong`] for
    /// more than [`MAX_SUBJECT_LEN`] bytes.
    pub fn new(kind: SubjectKind, value: &str, sensitivity: Sensitivity) -> Result<Self, Error> {
        if value.is_empty() {
            return Err(Error::EmptySubject);
        }
        Ok(Self {
            kind,
            sensitivity,
            value: BoundedText::new(value)?,
            pseudonym: None,
        })
    }

    /// Attaches a caller-computed pseudonym (e.g. a truncated keyed MAC in
    /// hex). This crate does not compute pseudonyms.
    ///
    /// # Errors
    ///
    /// [`Error::EmptySubject`] for an empty pseudonym, [`Error::TextTooLong`]
    /// for more than [`MAX_PSEUDONYM_LEN`] bytes.
    pub fn with_pseudonym(mut self, pseudonym: &str) -> Result<Self, Error> {
        if pseudonym.is_empty() {
            return Err(Error::EmptySubject);
        }
        self.pseudonym = Some(BoundedText::new(pseudonym)?);
        Ok(self)
    }

    /// Identifier kind.
    #[must_use]
    pub const fn kind(&self) -> SubjectKind {
        self.kind
    }

    /// Declared sensitivity.
    #[must_use]
    pub const fn sensitivity(&self) -> Sensitivity {
        self.sensitivity
    }

    /// The raw, **unredacted** value. Prefer [`Subject::redacted`] for output.
    #[must_use]
    pub fn raw_value(&self) -> &str {
        self.value.as_str()
    }

    /// The caller-supplied pseudonym, if any.
    #[must_use]
    pub fn pseudonym(&self) -> Option<&str> {
        self.pseudonym.as_ref().map(BoundedText::as_str)
    }

    /// `true` if both subjects identify the same entity (same kind and value).
    /// Sensitivity and pseudonym are not part of the identity.
    #[must_use]
    pub fn same_identity(&self, other: &Self) -> bool {
        self.kind == other.kind && self.value == other.value
    }

    /// Ordering over the identity (kind, then value bytes).
    #[must_use]
    pub fn identity_cmp(&self, other: &Self) -> Ordering {
        self.kind
            .cmp(&other.kind)
            .then_with(|| self.value.cmp(&other.value))
    }

    /// Raises the sensitivity to at least `sensitivity` (never lowers it).
    pub fn raise_sensitivity(&mut self, sensitivity: Sensitivity) {
        if sensitivity > self.sensitivity {
            self.sensitivity = sensitivity;
        }
    }

    pub(crate) fn adopt_pseudonym_from(&mut self, other: &Self) {
        if self.pseudonym.is_none() {
            self.pseudonym = other.pseudonym;
        }
    }

    /// A `Display` view of the value after applying `policy`.
    ///
    /// The output is raw text (not escaped). Use the `json` module for JSON.
    #[must_use]
    pub fn redacted<'s>(&'s self, policy: &RedactionPolicy) -> Redacted<'s> {
        Redacted {
            subject: self,
            mode: policy.effective_mode(self),
            mask_keep: policy.mask_keep,
        }
    }
}

impl fmt::Debug for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Subject")
            .field("kind", &self.kind)
            .field("sensitivity", &self.sensitivity)
            .field("value_len", &self.value.len())
            .field("has_pseudonym", &self.pseudonym.is_some())
            .finish()
    }
}

/// A subject value rendered under a redaction policy. See [`Subject::redacted`].
#[derive(Clone, Copy)]
pub struct Redacted<'s> {
    subject: &'s Subject,
    mode: RedactionMode,
    mask_keep: u8,
}

impl Redacted<'_> {
    /// The effective redaction mode.
    #[must_use]
    pub const fn mode(&self) -> RedactionMode {
        self.mode
    }

    /// `true` if rendering produces no value at all.
    #[must_use]
    pub fn is_omitted(&self) -> bool {
        self.mode == RedactionMode::Omitted
    }
}

const MASK_SEPARATORS: [char; 5] = [':', '-', '.', '_', '/'];

impl fmt::Display for Redacted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.mode {
            RedactionMode::Full => f.write_str(self.subject.raw_value()),
            RedactionMode::Masked => {
                let value = self.subject.raw_value();
                // Bounded by MAX_SUBJECT_LEN bytes.
                let total = value.chars().count();
                let keep = core::cmp::min(usize::from(self.mask_keep), total / 2);
                for (i, c) in value.chars().enumerate() {
                    if i < keep || MASK_SEPARATORS.contains(&c) {
                        f.write_char(c)?;
                    } else {
                        f.write_char('*')?;
                    }
                }
                Ok(())
            }
            RedactionMode::Pseudonymized => f.write_str(self.subject.pseudonym().unwrap_or("")),
            RedactionMode::Omitted => Ok(()),
        }
    }
}

impl fmt::Debug for Redacted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Redacted")
            .field("mode", &self.mode)
            .field("value", &format_args!("{self}"))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    fn mac(sens: Sensitivity) -> Subject {
        Subject::new(SubjectKind::MacAddress, "02:00:00:00:00:01", sens).unwrap()
    }

    #[test]
    fn subject_bounds() {
        assert_eq!(
            Subject::new(SubjectKind::Other, "", Sensitivity::Public),
            Err(Error::EmptySubject)
        );
        let max = "a".repeat(MAX_SUBJECT_LEN);
        assert!(Subject::new(SubjectKind::Other, &max, Sensitivity::Public).is_ok());
        let over = "a".repeat(MAX_SUBJECT_LEN + 1);
        assert_eq!(
            Subject::new(SubjectKind::Other, &over, Sensitivity::Public),
            Err(Error::TextTooLong)
        );
        let s = mac(Sensitivity::Personal);
        assert_eq!(s.clone().with_pseudonym(""), Err(Error::EmptySubject));
        let p_over = "p".repeat(MAX_PSEUDONYM_LEN + 1);
        assert_eq!(s.with_pseudonym(&p_over), Err(Error::TextTooLong));
    }

    #[test]
    fn debug_does_not_leak_value() {
        let s = mac(Sensitivity::Personal).with_pseudonym("pz-1").unwrap();
        let d = std::format!("{s:?}");
        assert!(!d.contains("02:00"));
        assert!(!d.contains("pz-1"));
        assert!(d.contains("value_len: 17"));
    }

    #[test]
    fn full_mode() {
        let s = mac(Sensitivity::Public);
        let r = s.redacted(&RedactionPolicy::PRIVACY_DEFAULT);
        assert_eq!(r.mode(), RedactionMode::Full);
        assert_eq!(r.to_string(), "02:00:00:00:00:01");
    }

    #[test]
    fn masked_mode_keeps_at_most_half() {
        // 17 chars, keep = min(8, 17 / 2 = 8) = 8 -> "02:00:00" kept,
        // remaining hex digits become '*', separators stay.
        let s = mac(Sensitivity::Personal);
        let r = s.redacted(&RedactionPolicy::PRIVACY_DEFAULT);
        assert_eq!(r.mode(), RedactionMode::Masked);
        assert_eq!(r.to_string(), "02:00:00:**:**:**");

        // 4 chars, keep = min(8, 2) = 2.
        let short = Subject::new(SubjectKind::Ssid, "abcd", Sensitivity::Personal).unwrap();
        assert_eq!(
            short.redacted(&RedactionPolicy::PRIVACY_DEFAULT).to_string(),
            "ab**"
        );

        // 1 char, keep = 0.
        let one = Subject::new(SubjectKind::Ssid, "x", Sensitivity::Personal).unwrap();
        assert_eq!(
            one.redacted(&RedactionPolicy::PRIVACY_DEFAULT).to_string(),
            "*"
        );

        // Multi-byte characters are masked per character.
        let uni = Subject::new(SubjectKind::Ssid, "ééé", Sensitivity::Personal).unwrap();
        let policy = RedactionPolicy {
            mask_keep: 0,
            ..RedactionPolicy::PRIVACY_DEFAULT
        };
        assert_eq!(uni.redacted(&policy).to_string(), "***");
    }

    #[test]
    fn secret_never_full_or_masked() {
        let s = Subject::new(SubjectKind::Other, "hunter2", Sensitivity::Secret).unwrap();
        let all_full = RedactionPolicy {
            public: RedactionMode::Full,
            internal: RedactionMode::Full,
            personal: RedactionMode::Full,
            secret: RedactionMode::Full,
            mask_keep: 8,
        };
        let r = s.redacted(&all_full);
        assert_eq!(r.mode(), RedactionMode::Omitted);
        assert_eq!(r.to_string(), "");
        let masked = RedactionPolicy {
            secret: RedactionMode::Masked,
            ..all_full
        };
        assert_eq!(s.redacted(&masked).mode(), RedactionMode::Omitted);
    }

    #[test]
    fn pseudonym_without_value_fails_closed() {
        let s = mac(Sensitivity::Personal);
        let r = s.redacted(&RedactionPolicy::PSEUDONYMIZE);
        assert_eq!(r.mode(), RedactionMode::Omitted);
        assert!(r.is_omitted());

        let p = mac(Sensitivity::Personal).with_pseudonym("dev-7f3a").unwrap();
        let r = p.redacted(&RedactionPolicy::PSEUDONYMIZE);
        assert_eq!(r.mode(), RedactionMode::Pseudonymized);
        assert_eq!(r.to_string(), "dev-7f3a");
    }

    #[test]
    fn strict_omits_non_public() {
        for sens in [
            Sensitivity::Internal,
            Sensitivity::Personal,
            Sensitivity::Secret,
        ] {
            assert_eq!(
                mac(sens).redacted(&RedactionPolicy::STRICT).mode(),
                RedactionMode::Omitted
            );
        }
    }

    #[test]
    fn identity_ignores_sensitivity_and_pseudonym() {
        let a = mac(Sensitivity::Public);
        let b = mac(Sensitivity::Secret).with_pseudonym("x").unwrap();
        assert!(a.same_identity(&b));
        assert_eq!(a.identity_cmp(&b), Ordering::Equal);
        let c = Subject::new(SubjectKind::Bssid, "02:00:00:00:00:01", Sensitivity::Public)
            .unwrap();
        assert!(!a.same_identity(&c));
    }

    #[test]
    fn raise_sensitivity_never_lowers() {
        let mut s = mac(Sensitivity::Personal);
        s.raise_sensitivity(Sensitivity::Public);
        assert_eq!(s.sensitivity(), Sensitivity::Personal);
        s.raise_sensitivity(Sensitivity::Secret);
        assert_eq!(s.sensitivity(), Sensitivity::Secret);
    }
}
