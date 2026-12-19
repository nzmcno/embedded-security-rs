//! Policy evaluation and findings.

use core::fmt;

use crate::{Characteristic, Policy, Properties, SecurityRequirement, Uuid};

/// Smallest valid encryption key size in octets (Core Spec Vol 3 Part H §2.3.4).
pub const MIN_VALID_KEY_SIZE: u8 = 7;
/// Largest valid encryption key size in octets (Core Spec Vol 3 Part H §2.3.4).
pub const MAX_VALID_KEY_SIZE: u8 = 16;

/// Finding severity, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Informational; review suggested.
    Info,
    /// Minor weakness or questionable metadata.
    Low,
    /// Policy requirement not met.
    Medium,
    /// Sensitive value reachable without link encryption.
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

/// Kind of access a finding refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Access {
    /// Read, notify or indicate.
    Read,
    /// Write, write without response or signed write.
    Write,
}

impl fmt::Display for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Read => "read",
            Self::Write => "write",
        })
    }
}

/// What a finding reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// Sensitive characteristic accessible without link encryption.
    SensitiveUnencrypted {
        /// Access kind.
        access: Access,
    },
    /// Sensitive characteristic encrypted but not requiring authentication.
    SensitiveUnauthenticated {
        /// Access kind.
        access: Access,
    },
    /// Sensitive characteristic not requiring authorization (only when the
    /// policy requires it).
    SensitiveUnauthorized {
        /// Access kind.
        access: Access,
    },
    /// Sensitive characteristic supports Write Without Response (no ATT-level
    /// acknowledgement of the write).
    SensitiveWriteWithoutResponse,
    /// Sensitive characteristic supports Authenticated Signed Writes, which
    /// use data signing rather than link encryption; confirm server handling.
    SensitiveSignedWrite,
    /// Sensitive characteristic has the Broadcast property; its value may be
    /// placed in (unencrypted) advertising data.
    SensitiveBroadcast,
    /// Required minimum key size is below the policy minimum.
    KeySizeBelowPolicy {
        /// Access kind.
        access: Access,
        /// Key size declared for the attribute.
        key_size: u8,
        /// Policy minimum.
        required: u8,
    },
    /// Encryption required for a sensitive characteristic but no minimum key
    /// size supplied (the server may accept any valid size).
    KeySizeUnspecified {
        /// Access kind.
        access: Access,
    },
    /// Declared key size outside 7..=16 octets: inconsistent metadata.
    InvalidKeySize {
        /// Access kind.
        access: Access,
        /// Declared value.
        key_size: u8,
    },
    /// Authentication required without encryption being set; treated as
    /// requiring encryption (LE authentication implies an encrypted link).
    AuthenticationWithoutEncryption {
        /// Access kind.
        access: Access,
    },
    /// Writable characteristic whose writes do not require encryption (only
    /// when `flag_unencrypted_writes` is set; not sensitive).
    UnencryptedWrite,
    /// Service listed in `review_services` is present.
    ReviewService,
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SensitiveUnencrypted { access } => {
                write!(f, "sensitive {access} access does not require encryption")
            }
            Self::SensitiveUnauthenticated { access } => {
                write!(f, "sensitive {access} access does not require authentication")
            }
            Self::SensitiveUnauthorized { access } => {
                write!(f, "sensitive {access} access does not require authorization")
            }
            Self::SensitiveWriteWithoutResponse => {
                f.write_str("sensitive characteristic supports write without response")
            }
            Self::SensitiveSignedWrite => {
                f.write_str("sensitive characteristic supports authenticated signed writes")
            }
            Self::SensitiveBroadcast => {
                f.write_str("sensitive characteristic has the broadcast property")
            }
            Self::KeySizeBelowPolicy {
                access,
                key_size,
                required,
            } => write!(
                f,
                "{access} key size {key_size} below policy minimum {required}"
            ),
            Self::KeySizeUnspecified { access } => {
                write!(f, "{access} requires encryption but no minimum key size is given")
            }
            Self::InvalidKeySize { access, key_size } => {
                write!(f, "{access} key size {key_size} outside 7..=16")
            }
            Self::AuthenticationWithoutEncryption { access } => {
                write!(f, "{access} requires authentication without encryption flag")
            }
            Self::UnencryptedWrite => f.write_str("writes do not require encryption"),
            Self::ReviewService => f.write_str("service listed for review"),
        }
    }
}

/// One audit finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// Severity.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
    /// Service UUID.
    pub service: Uuid,
    /// Characteristic UUID (`None` for service-level findings).
    pub characteristic: Option<Uuid>,
    /// Characteristic value handle, if supplied.
    pub handle: Option<u16>,
}

impl Finding {
    const PLACEHOLDER: Self = Self {
        severity: Severity::Info,
        kind: FindingKind::ReviewService,
        service: Uuid::Uuid16(0),
        characteristic: None,
        handle: None,
    };
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] service {}", self.severity, self.service)?;
        if let Some(c) = self.characteristic {
            write!(f, " characteristic {c}")?;
        }
        if let Some(h) = self.handle {
            write!(f, " handle 0x{h:04X}")?;
        }
        write!(f, ": {}", self.kind)
    }
}

/// Fixed-capacity findings buffer. Findings beyond `N` are counted in
/// [`Findings::dropped`].
#[derive(Clone)]
pub struct Findings<const N: usize> {
    items: [Finding; N],
    len: usize,
    dropped: u32,
}

impl<const N: usize> Findings<N> {
    /// Creates an empty buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [Finding::PLACEHOLDER; N],
            len: 0,
            dropped: 0,
        }
    }

    /// Recorded findings in emission order.
    #[must_use]
    pub fn as_slice(&self) -> &[Finding] {
        self.items.get(..self.len).unwrap_or(&[])
    }

    /// Number of recorded findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if nothing is recorded.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit (saturating).
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// `true` if a recorded finding has this kind.
    #[must_use]
    pub fn contains(&self, kind: &FindingKind) -> bool {
        self.as_slice().iter().any(|f| f.kind == *kind)
    }

    /// Removes all findings and resets the dropped counter.
    pub fn clear(&mut self) {
        self.len = 0;
        self.dropped = 0;
    }

    fn push(&mut self, finding: Finding) {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = finding;
            self.len += 1;
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }
}

impl<const N: usize> Default for Findings<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> fmt::Debug for Findings<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Findings")
            .field("items", &self.as_slice())
            .field("dropped", &self.dropped)
            .finish()
    }
}

/// Totals for one [`audit`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct AuditSummary {
    /// Services evaluated.
    pub services: usize,
    /// Characteristics evaluated.
    pub characteristics: usize,
    /// Characteristics classed as sensitive by the policy.
    pub sensitive: usize,
    /// Findings emitted by this call (recorded + dropped).
    pub emitted: usize,
    /// Findings from this call that did not fit in the buffer.
    pub dropped: usize,
    /// Highest severity emitted by this call, including dropped findings.
    pub max_severity: Option<Severity>,
}

struct Sink<'f, const N: usize> {
    out: &'f mut Findings<N>,
    emitted: usize,
    dropped: usize,
    max: Option<Severity>,
}

impl<const N: usize> Sink<'_, N> {
    fn emit(&mut self, finding: Finding) {
        self.emitted = self.emitted.saturating_add(1);
        self.max = Some(match self.max {
            Some(m) if m >= finding.severity => m,
            _ => finding.severity,
        });
        let before = self.out.len();
        self.out.push(finding);
        if self.out.len() == before {
            self.dropped = self.dropped.saturating_add(1);
        }
    }
}

/// Evaluates services and characteristics against `policy`, appending
/// findings to `out` in input order (services first, then characteristics).
///
/// Infallible and panic-free; work is O(services × review list +
/// characteristics × (sensitive lists)). Existing content of `out` is kept.
pub fn audit<const N: usize>(
    services: &[Uuid],
    characteristics: &[Characteristic],
    policy: &Policy<'_>,
    out: &mut Findings<N>,
) -> AuditSummary {
    let mut sink = Sink {
        out,
        emitted: 0,
        dropped: 0,
        max: None,
    };
    let mut summary = AuditSummary {
        services: services.len(),
        characteristics: characteristics.len(),
        ..AuditSummary::default()
    };

    for &service in services {
        if service.is_in(policy.review_services) {
            sink.emit(Finding {
                severity: Severity::Info,
                kind: FindingKind::ReviewService,
                service,
                characteristic: None,
                handle: None,
            });
        }
    }

    for c in characteristics {
        let sensitive = policy.is_sensitive(c.uuid, c.service);
        if sensitive {
            summary.sensitive = summary.sensitive.saturating_add(1);
        }
        let mut emit = |severity: Severity, kind: FindingKind| {
            sink.emit(Finding {
                severity,
                kind,
                service: c.service,
                characteristic: Some(c.uuid),
                handle: c.handle,
            });
        };

        let props = c.properties;
        if props.exposes_value() {
            check_access(Access::Read, &c.read, sensitive, policy, &mut emit);
        }
        if props.is_writable() {
            check_access(Access::Write, &c.write, sensitive, policy, &mut emit);
        }

        if sensitive {
            if policy.flag_write_without_response_on_sensitive {
                if props.contains(Properties::WRITE_WITHOUT_RESPONSE) {
                    emit(Severity::Medium, FindingKind::SensitiveWriteWithoutResponse);
                }
                if props.contains(Properties::AUTHENTICATED_SIGNED_WRITES) {
                    emit(Severity::Info, FindingKind::SensitiveSignedWrite);
                }
            }
            if policy.flag_broadcast_on_sensitive && props.contains(Properties::BROADCAST) {
                emit(Severity::Medium, FindingKind::SensitiveBroadcast);
            }
        } else if policy.flag_unencrypted_writes
            && props.is_writable()
            && !c.write.effective_encryption()
        {
            emit(Severity::Low, FindingKind::UnencryptedWrite);
        }
    }

    summary.emitted = sink.emitted;
    summary.dropped = sink.dropped;
    summary.max_severity = sink.max;
    summary
}

/// Checks one access requirement. Metadata checks (key size range,
/// authentication without encryption) apply to every characteristic; policy
/// checks apply to sensitive ones; key size versus policy applies to all
/// encrypted accesses (Medium if sensitive, Low otherwise).
fn check_access(
    access: Access,
    req: &SecurityRequirement,
    sensitive: bool,
    policy: &Policy<'_>,
    emit: &mut impl FnMut(Severity, FindingKind),
) {
    if req.authentication && !req.encryption {
        emit(
            Severity::Info,
            FindingKind::AuthenticationWithoutEncryption { access },
        );
    }
    let key_size_valid = match req.min_key_size {
        Some(k) if !(MIN_VALID_KEY_SIZE..=MAX_VALID_KEY_SIZE).contains(&k) => {
            emit(
                Severity::Low,
                FindingKind::InvalidKeySize {
                    access,
                    key_size: k,
                },
            );
            false
        }
        _ => true,
    };
    let encrypted = req.effective_encryption();

    if sensitive {
        if !encrypted {
            emit(Severity::High, FindingKind::SensitiveUnencrypted { access });
        } else if policy.require_authentication_for_sensitive && !req.authentication {
            emit(
                Severity::Medium,
                FindingKind::SensitiveUnauthenticated { access },
            );
        }
        if policy.require_authorization_for_sensitive && !req.authorization {
            emit(
                Severity::Medium,
                FindingKind::SensitiveUnauthorized { access },
            );
        }
    }

    if encrypted && key_size_valid {
        match req.min_key_size {
            Some(k) if k < policy.min_key_size => emit(
                if sensitive {
                    Severity::Medium
                } else {
                    Severity::Low
                },
                FindingKind::KeySizeBelowPolicy {
                    access,
                    key_size: k,
                    required: policy.min_key_size,
                },
            ),
            None if sensitive && policy.min_key_size > MIN_VALID_KEY_SIZE => {
                emit(Severity::Info, FindingKind::KeySizeUnspecified { access });
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SVC: Uuid = Uuid::Uuid128(0x0000_AA00_0000_4000_8000_0000_0000_0001);
    const SECRET: Uuid = Uuid::Uuid128(0x0000_AA01_0000_4000_8000_0000_0000_0001);
    const PLAIN: Uuid = Uuid::Uuid16(0x2A19);
    const REVIEW: Uuid = Uuid::Uuid16(0xFFF0);

    fn strong() -> SecurityRequirement {
        SecurityRequirement::new()
            .with_encryption(true)
            .with_authentication(true)
            .with_min_key_size(16)
    }

    fn rw() -> Properties {
        Properties::from_bits(Properties::READ | Properties::WRITE)
    }

    #[test]
    fn compliant_sensitive_has_no_findings() {
        let list = [SECRET];
        let policy = Policy::new().with_sensitive_characteristics(&list);
        let chars = [Characteristic::new(SVC, SECRET, rw())
            .with_read(strong())
            .with_write(strong())];
        let mut out = Findings::<8>::new();
        let s = audit(&[SVC], &chars, &policy, &mut out);
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(s.sensitive, 1);
        assert_eq!(s.max_severity, None);
    }

    #[test]
    fn unencrypted_sensitive_is_high() {
        let list = [SECRET];
        let policy = Policy::new().with_sensitive_characteristics(&list);
        let chars = [Characteristic::new(SVC, SECRET, rw()).with_handle(0x0010)];
        let mut out = Findings::<8>::new();
        let s = audit(&[], &chars, &policy, &mut out);
        assert!(out.contains(&FindingKind::SensitiveUnencrypted {
            access: Access::Read
        }));
        assert!(out.contains(&FindingKind::SensitiveUnencrypted {
            access: Access::Write
        }));
        assert_eq!(s.max_severity, Some(Severity::High));
        assert_eq!(out.as_slice()[0].handle, Some(0x0010));
    }

    #[test]
    fn encrypted_but_unauthenticated_is_medium() {
        let list = [SECRET];
        let policy = Policy::new().with_sensitive_characteristics(&list);
        let enc = SecurityRequirement::new()
            .with_encryption(true)
            .with_min_key_size(16);
        let chars = [Characteristic::new(
            SVC,
            SECRET,
            Properties::from_bits(Properties::NOTIFY),
        )
        .with_read(enc)];
        let mut out = Findings::<8>::new();
        let s = audit(&[], &chars, &policy, &mut out);
        assert_eq!(out.len(), 1);
        assert!(out.contains(&FindingKind::SensitiveUnauthenticated {
            access: Access::Read
        }));
        assert_eq!(s.max_severity, Some(Severity::Medium));
    }

    #[test]
    fn wwr_signed_and_broadcast_on_sensitive() {
        let svcs = [SVC];
        let policy = Policy::new().with_sensitive_services(&svcs);
        let props = Properties::from_bits(
            Properties::WRITE_WITHOUT_RESPONSE
                | Properties::AUTHENTICATED_SIGNED_WRITES
                | Properties::BROADCAST,
        );
        let chars = [Characteristic::new(SVC, PLAIN, props).with_write(strong())];
        let mut out = Findings::<8>::new();
        let _ = audit(&[], &chars, &policy, &mut out);
        assert!(out.contains(&FindingKind::SensitiveWriteWithoutResponse));
        assert!(out.contains(&FindingKind::SensitiveSignedWrite));
        assert!(out.contains(&FindingKind::SensitiveBroadcast));
        assert_eq!(out.len(), 3);
    }

    #[test]
    fn key_size_rules() {
        let list = [SECRET];
        let policy = Policy::new().with_sensitive_characteristics(&list);
        let weak = strong().with_min_key_size(7);
        let chars = [
            Characteristic::new(SVC, SECRET, Properties::from_bits(Properties::READ)).with_read(weak),
            Characteristic::new(SVC, SECRET, Properties::from_bits(Properties::READ))
                .with_read(strong().with_min_key_size(6)),
            Characteristic::new(SVC, SECRET, Properties::from_bits(Properties::READ))
                .with_read(strong().with_min_key_size(17)),
            Characteristic::new(SVC, PLAIN, Properties::from_bits(Properties::READ)).with_read(weak),
        ];
        let mut out = Findings::<8>::new();
        let _ = audit(&[], &chars, &policy, &mut out);
        let f = out.as_slice();
        assert_eq!(
            f[0].kind,
            FindingKind::KeySizeBelowPolicy {
                access: Access::Read,
                key_size: 7,
                required: 16
            }
        );
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(
            f[1].kind,
            FindingKind::InvalidKeySize {
                access: Access::Read,
                key_size: 6
            }
        );
        assert_eq!(
            f[2].kind,
            FindingKind::InvalidKeySize {
                access: Access::Read,
                key_size: 17
            }
        );
        // Non-sensitive weak key size: Low.
        assert_eq!(f[3].severity, Severity::Low);
        assert_eq!(f.len(), 4);
    }

    #[test]
    fn key_size_unspecified_info() {
        let list = [SECRET];
        let policy = Policy::new().with_sensitive_characteristics(&list);
        let req = SecurityRequirement::new()
            .with_encryption(true)
            .with_authentication(true);
        let chars = [Characteristic::new(SVC, SECRET, Properties::from_bits(Properties::READ))
            .with_read(req)];
        let mut out = Findings::<4>::new();
        let _ = audit(&[], &chars, &policy, &mut out);
        assert_eq!(out.len(), 1);
        assert!(out.contains(&FindingKind::KeySizeUnspecified {
            access: Access::Read
        }));
    }

    #[test]
    fn authentication_without_encryption_is_info_and_counts_as_encrypted() {
        let list = [SECRET];
        let policy = Policy::new().with_sensitive_characteristics(&list);
        let req = SecurityRequirement::new()
            .with_authentication(true)
            .with_min_key_size(16);
        let chars = [Characteristic::new(SVC, SECRET, Properties::from_bits(Properties::READ))
            .with_read(req)];
        let mut out = Findings::<4>::new();
        let s = audit(&[], &chars, &policy, &mut out);
        assert_eq!(out.len(), 1);
        assert!(out.contains(&FindingKind::AuthenticationWithoutEncryption {
            access: Access::Read
        }));
        assert_eq!(s.max_severity, Some(Severity::Info));
    }

    #[test]
    fn review_service_and_unencrypted_write_option() {
        let review = [REVIEW];
        let mut policy = Policy::new().with_review_services(&review);
        policy.flag_unencrypted_writes = true;
        let chars = [
            Characteristic::new(REVIEW, PLAIN, Properties::from_bits(Properties::WRITE)),
            Characteristic::new(REVIEW, PLAIN, Properties::from_bits(Properties::READ)),
        ];
        let mut out = Findings::<4>::new();
        let s = audit(&[Uuid::Uuid16(0x1800), REVIEW], &chars, &policy, &mut out);
        assert_eq!(out.as_slice()[0].kind, FindingKind::ReviewService);
        assert_eq!(out.as_slice()[0].characteristic, None);
        assert!(out.contains(&FindingKind::UnencryptedWrite));
        assert_eq!(out.len(), 2);
        assert_eq!(s.sensitive, 0);
    }

    #[test]
    fn authorization_policy() {
        let list = [SECRET];
        let mut policy = Policy::new().with_sensitive_characteristics(&list);
        policy.require_authorization_for_sensitive = true;
        let chars = [Characteristic::new(SVC, SECRET, Properties::from_bits(Properties::READ))
            .with_read(strong())];
        let mut out = Findings::<4>::new();
        let _ = audit(&[], &chars, &policy, &mut out);
        assert!(out.contains(&FindingKind::SensitiveUnauthorized {
            access: Access::Read
        }));
        let chars = [chars[0].with_read(strong().with_authorization(true))];
        let mut out = Findings::<4>::new();
        let _ = audit(&[], &chars, &policy, &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn capacity_and_dropped_summary() {
        let list = [SECRET];
        let policy = Policy::new().with_sensitive_characteristics(&list);
        let chars = [Characteristic::new(SVC, SECRET, rw())];
        let mut out = Findings::<1>::new();
        let s = audit(&[], &chars, &policy, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(s.emitted, 2);
        assert_eq!(s.dropped, 1);
        assert_eq!(out.dropped(), 1);
        let mut zero = Findings::<0>::new();
        let s = audit(&[], &chars, &policy, &mut zero);
        assert_eq!(s.dropped, 2);
        assert_eq!(s.max_severity, Some(Severity::High));
    }

    #[test]
    fn empty_inputs() {
        let mut out = Findings::<2>::new();
        let s = audit(&[], &[], &Policy::default(), &mut out);
        assert_eq!(s, AuditSummary::default());
        assert!(out.is_empty());
    }

    #[test]
    fn display_format() {
        let f = Finding {
            severity: Severity::High,
            kind: FindingKind::SensitiveUnencrypted {
                access: Access::Write,
            },
            service: Uuid::Uuid16(0x180F),
            characteristic: Some(Uuid::Uuid16(0x2A19)),
            handle: Some(0x0003),
        };
        assert_eq!(
            std::format!("{f}"),
            "[high] service 0x180F characteristic 0x2A19 handle 0x0003: sensitive write access does not require encryption"
        );
    }
}
