//! CRL hygiene assessment against RFC 5280.

use core::fmt;

use crate::crl::{Crl, CrlVersion, DuplicateCheck};
use crate::finding::{Finding, Findings};
use crate::oid::SignatureAlgorithm;
use crate::time::{is_future, is_past, CrlTime};

/// Caller-supplied inputs for [`assess`]. `Debug` hides the issuer name.
#[derive(Clone, Copy)]
pub struct AssessPolicy<'p> {
    now: i64,
    clock_skew_secs: u32,
    expected_issuer: Option<&'p [u8]>,
    duplicate_check_budget: u32,
}

impl<'p> AssessPolicy<'p> {
    /// Default for [`Self::with_duplicate_check_budget`]: enough to compare
    /// every pair of about 1400 unsorted entries of less than 64 octets each.
    pub const DEFAULT_DUPLICATE_CHECK_BUDGET: u32 = 1_000_000;

    /// Evaluates at `now` (Unix seconds, UTC), without clock tolerance and
    /// without an expected issuer.
    #[must_use]
    pub const fn new(now: i64) -> Self {
        Self {
            now,
            clock_skew_secs: 0,
            expected_issuer: None,
            duplicate_check_budget: Self::DEFAULT_DUPLICATE_CHECK_BUDGET,
        }
    }

    /// Tolerated clock error in seconds.
    #[must_use]
    pub const fn with_clock_skew(mut self, seconds: u32) -> Self {
        self.clock_skew_secs = seconds;
        self
    }

    /// The CRL issuer to expect, as a complete DER `Name`. Compared byte by
    /// byte: the same name in another string encoding is reported as a
    /// mismatch.
    #[must_use]
    pub const fn with_expected_issuer(mut self, issuer_der: &'p [u8]) -> Self {
        self.expected_issuer = Some(issuer_der);
        self
    }

    /// Work budget of the duplicate check; see [`Crl::find_duplicate`].
    #[must_use]
    pub const fn with_duplicate_check_budget(mut self, comparisons: u32) -> Self {
        self.duplicate_check_budget = comparisons;
        self
    }
}

impl fmt::Debug for AssessPolicy<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssessPolicy")
            .field("now", &self.now)
            .field("clock_skew_secs", &self.clock_skew_secs)
            .field("has_expected_issuer", &self.expected_issuer.is_some())
            .field("duplicate_check_budget", &self.duplicate_check_budget)
            .finish_non_exhaustive()
    }
}

/// Reports deviations from RFC 5280 and properties that limit what the CRL
/// can prove. **An empty result does not mean the CRL is authentic**: the
/// signature is not verified.
#[must_use]
pub fn assess(crl: &Crl<'_>, policy: &AssessPolicy<'_>) -> Findings {
    let mut out = Findings::new();
    let stats = crl.entry_stats();
    let extensions = crl.extensions();
    assess_times(crl, policy, &mut out);

    match crl.version() {
        CrlVersion::Unknown(raw) => out.push_if(true, Finding::InvalidVersion(raw)),
        CrlVersion::V1 => {
            let extended = crl.has_extensions() || stats.with_extensions > 0;
            out.push_if(!extended, Finding::Version1);
            out.push_if(
                extended,
                Finding::ExtensionsInV1 {
                    crl_extensions: crl.has_extensions(),
                    entries: stats.with_extensions,
                },
            );
        }
        CrlVersion::V2 => {}
    }

    out.push_if(
        extensions.unprocessed_critical > 0 || stats.unprocessed_critical > 0,
        Finding::UnknownCriticalExtension {
            crl_extensions: extensions.unprocessed_critical,
            entries: stats.unprocessed_critical,
        },
    );
    out.push_if(
        extensions.wrong_criticality > 0 || stats.wrong_criticality > 0,
        Finding::WrongCriticality {
            crl_extensions: extensions.wrong_criticality,
            entries: stats.wrong_criticality,
        },
    );

    match crl.find_duplicate(policy.duplicate_check_budget) {
        DuplicateCheck::Unique => {}
        DuplicateCheck::Duplicate { first, second } => {
            out.push_if(true, Finding::DuplicateSerial { first, second });
        }
        DuplicateCheck::BudgetExhausted => out.push_if(true, Finding::DuplicateCheckIncomplete),
    }

    out.push_if(crl.is_delta(), Finding::DeltaCrl);
    out.push_if(
        !crl.is_delta() && stats.remove_from_crl > 0,
        Finding::RemoveFromCrlInBase {
            entries: stats.remove_from_crl,
        },
    );
    out.push_if(
        policy
            .expected_issuer
            .is_some_and(|expected| expected != crl.issuer_der()),
        Finding::IssuerMismatch,
    );

    let algorithm = crl.signature_algorithm();
    out.push_if(
        !crl.signature_algorithms_match(),
        Finding::SignatureAlgorithmMismatch,
    );
    out.push_if(
        algorithm.uses_weak_hash(),
        Finding::WeakSignatureAlgorithm(algorithm),
    );
    out.push_if(
        matches!(
            algorithm,
            SignatureAlgorithm::RsaPss | SignatureAlgorithm::Unknown
        ),
        Finding::SignatureHashUnknown(algorithm),
    );

    // The v1 format has no field for these two. The version finding covers it.
    let expects_extensions = crl.version() != CrlVersion::V1 || crl.has_extensions();
    out.push_if(
        expects_extensions && extensions.crl_number.is_none(),
        Finding::CrlNumberMissing,
    );
    out.push_if(
        expects_extensions
            && extensions
                .authority_key_identifier
                .and_then(|aki| aki.key_identifier)
                .is_none(),
        Finding::KeyIdentifierMissing,
    );
    out.push_if(
        stats.non_minimal_serial > 0,
        Finding::NonMinimalSerial {
            entries: stats.non_minimal_serial,
        },
    );
    out.push_if(
        stats.unknown_reason > 0,
        Finding::UnknownReason {
            entries: stats.unknown_reason,
        },
    );

    if let Some(idp) = &extensions.issuing_distribution_point {
        out.push_if(true, Finding::ScopedByIdp);
        out.push_if(idp.has_conflicting_scope(), Finding::ConflictingIdpScope);
    }
    out.push_if(crl.is_indirect(), Finding::IndirectCrl);
    out.push_if(
        !crl.is_indirect() && stats.certificate_issuer > 0,
        Finding::CertificateIssuerOutsideIndirect {
            entries: stats.certificate_issuer,
        },
    );
    out
}

fn assess_times(crl: &Crl<'_>, policy: &AssessPolicy<'_>, out: &mut Findings) {
    let now = policy.now;
    let skew = policy.clock_skew_secs;
    let this_update = crl.this_update().unix_seconds;
    match crl.next_update().map(|t| t.unix_seconds) {
        None => out.push_if(true, Finding::NextUpdateMissing),
        Some(next_update) => {
            out.push_if(
                is_past(next_update, now, skew),
                Finding::Stale { next_update, now },
            );
            out.push_if(
                next_update < this_update,
                Finding::NextUpdateBeforeThisUpdate {
                    this_update,
                    next_update,
                },
            );
        }
    }
    out.push_if(
        is_future(this_update, now, skew),
        Finding::ThisUpdateInFuture { this_update, now },
    );

    let update_times = !crl.this_update().follows_encoding_rule()
        || crl
            .next_update()
            .is_some_and(|t: CrlTime| !t.follows_encoding_rule());
    let entries = crl.entry_stats().time_encoding;
    out.push_if(
        update_times || entries > 0,
        Finding::TimeEncoding {
            update_times,
            entries,
        },
    );
}
