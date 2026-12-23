//! Verdict on the protection of one attempt.

use core::fmt;

use crate::session::{Comparison, Outcome, Summary};
use crate::value::{Algorithm, AuthMethod, EntropyEstimate, PublicKeyChoice};

/// Why an exchange was open to an active attacker in the middle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Weakness {
    /// Public key in band and no OOB authentication.
    NoAuthentication,
    /// Public key in band with the CMAC algorithm. Its OOB authentication can
    /// be defeated whatever the method (CVE-2020-26556, -26557, -26559;
    /// Mesh Security Overview, Table 3.2).
    OldAlgorithm,
    /// Both sides sent the same public key, confirmation or random. The
    /// specification rejects equal public keys (section 5.4.2.3) and equal
    /// confirmations (section 5.4.2.4.2). For equal confirmations and randoms
    /// see also the SIG's advice on CVE-2020-26560.
    IdenticalValues,
}

impl fmt::Display for Weakness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoAuthentication => "public key in band and no OOB authentication",
            Self::OldAlgorithm => "public key in band with the old CMAC algorithm",
            Self::IdenticalValues => "both sides sent an identical value",
        })
    }
}

/// Why there is no verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UnknownReason {
    /// No provisioning attempt in the recording.
    NoAttempt,
    /// The Start PDU is missing.
    NoStart,
    /// Start has a reserved algorithm or public key type, a prohibited
    /// method, or size 0 for an input or output value.
    UnusableStart,
    /// The recording has anomalies in this attempt.
    Anomalies,
    /// Steps are missing in the recording.
    MissingSteps,
    /// The attempt has no Complete PDU.
    NotCompleted,
}

impl fmt::Display for UnknownReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoAttempt => "no provisioning attempt in the recording",
            Self::NoStart => "no Start PDU in the recording",
            Self::UnusableStart => "Start has reserved or prohibited values",
            Self::Anomalies => "the attempt has anomalies",
            Self::MissingSteps => "steps are missing in the recording",
            Self::NotCompleted => "the attempt was not completed",
        })
    }
}

/// Protection of the latest attempt against an active attacker in the middle,
/// after Tables 3.1 and 3.2 of the SIG's Mesh Security Overview v1.0.
///
/// No variant means "secure". The two `DependsOn` variants name what the
/// recording cannot show and the owner has to check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Protection {
    /// The recording does not allow a verdict.
    Unknown(UnknownReason),
    /// Not protected. Also reported for incomplete recordings, because no
    /// later PDU can repair the cause.
    NotProtected(Weakness),
    /// New algorithm, public key in band, OOB authentication: as good as the
    /// OOB value is random and secret.
    DependsOnOobValue {
        /// Upper bound for an input or output value. `None` for static OOB
        /// and for sizes and actions that v1.1 reserves.
        estimate: Option<EntropyEstimate>,
    },
    /// The provisioner says it had the device's public key from another
    /// source. Which source, and whether a certificate was checked, is not
    /// visible.
    DependsOnKeySource,
}

impl fmt::Display for Protection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(reason) => write!(f, "unknown: {reason}"),
            Self::NotProtected(weakness) => write!(f, "not protected: {weakness}"),
            Self::DependsOnOobValue { estimate: None } => {
                f.write_str("depends on the OOB value, whose strength is not visible")
            }
            Self::DependsOnOobValue {
                estimate: Some(estimate),
            } => write!(f, "depends on the OOB value: {estimate}"),
            Self::DependsOnKeySource => {
                f.write_str("depends on where the provisioner got the device's public key")
            }
        }
    }
}

pub(crate) fn judge(summary: &Summary) -> Protection {
    let identical = [summary.public_keys, summary.confirmations, summary.randoms]
        .contains(&Comparison::Identical);
    if identical {
        return Protection::NotProtected(Weakness::IdenticalValues);
    }
    let Some(start) = summary.start else {
        return Protection::Unknown(if summary.outcome == Outcome::NoAttempt {
            UnknownReason::NoAttempt
        } else {
            UnknownReason::NoStart
        });
    };
    let user_value = matches!(start.method, AuthMethod::OutputOob | AuthMethod::InputOob);
    if matches!(start.algorithm, Algorithm::Reserved(_))
        || matches!(start.public_key, PublicKeyChoice::Reserved(_))
        || matches!(start.method, AuthMethod::Prohibited(_))
        || (user_value && start.size == 0)
    {
        return Protection::Unknown(UnknownReason::UnusableStart);
    }
    let key_in_band = start.public_key == PublicKeyChoice::InBand;
    if key_in_band && start.method == AuthMethod::NoOob {
        return Protection::NotProtected(Weakness::NoAuthentication);
    }
    if key_in_band && start.algorithm == Algorithm::CmacAes128 {
        return Protection::NotProtected(Weakness::OldAlgorithm);
    }
    if !summary.anomalies.is_empty() {
        return Protection::Unknown(UnknownReason::Anomalies);
    }
    if !summary.missing.is_empty() {
        return Protection::Unknown(UnknownReason::MissingSteps);
    }
    if summary.outcome != Outcome::Completed {
        return Protection::Unknown(UnknownReason::NotCompleted);
    }
    if key_in_band {
        Protection::DependsOnOobValue {
            estimate: start.estimate(),
        }
    } else {
        Protection::DependsOnKeySource
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Direction, ProvisioningSession};
    use std::string::ToString;

    fn after_start(start: [u8; 5]) -> Protection {
        let [a, b, c, d, e] = start;
        let mut session = ProvisioningSession::new();
        session
            .feed_bytes(Direction::ProvisionerToDevice, &[0x02, a, b, c, d, e])
            .unwrap();
        session.summary().protection()
    }

    #[test]
    fn verdicts_that_start_alone_decides() {
        use Protection::{NotProtected, Unknown};
        for (start, expected) in [
            ([0, 0, 0, 0, 0], NotProtected(Weakness::NoAuthentication)),
            ([1, 0, 0, 0, 0], NotProtected(Weakness::NoAuthentication)),
            ([0, 0, 1, 0, 0], NotProtected(Weakness::OldAlgorithm)),
            ([0, 0, 2, 4, 8], NotProtected(Weakness::OldAlgorithm)),
            ([2, 0, 0, 0, 0], Unknown(UnknownReason::UnusableStart)),
            ([1, 2, 1, 0, 0], Unknown(UnknownReason::UnusableStart)),
            ([1, 0, 4, 0, 0], Unknown(UnknownReason::UnusableStart)),
            ([1, 0, 2, 4, 0], Unknown(UnknownReason::UnusableStart)),
            ([1, 0, 3, 3, 0], Unknown(UnknownReason::UnusableStart)),
            // Good so far, but Invite and Capabilities are missing.
            ([1, 0, 1, 0, 0], Unknown(UnknownReason::MissingSteps)),
            ([0, 1, 0, 0, 0], Unknown(UnknownReason::MissingSteps)),
        ] {
            assert_eq!(after_start(start), expected, "{start:?}");
        }
    }

    #[test]
    fn empty_session() {
        let protection = ProvisioningSession::new().summary().protection();
        assert_eq!(protection, Protection::Unknown(UnknownReason::NoAttempt));
        assert_eq!(
            protection.to_string(),
            "unknown: no provisioning attempt in the recording"
        );
    }
}
