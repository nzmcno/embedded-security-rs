//! Boot stages and confidence.

use core::fmt;

/// Which part of the boot printed a line, inferred from the lines before it.
///
/// Ordered: within one boot the stage only moves forward.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Stage {
    /// No boot start seen yet; the capture may have begun while the application ran.
    Unknown,
    /// ROM (first-stage) output.
    Rom,
    /// Second-stage bootloader, before it reported loading the application.
    Bootloader,
    /// After the bootloader reported loading the application and before the first sign of
    /// the application. The bootloader prints its Secure Boot and flash-encryption state
    /// here, but an application with silent start-up looks the same.
    Handoff,
    /// The application image has control; `app_main` is not known to have started.
    AppStartup,
    /// The main task has started.
    AppMain,
}

impl Stage {
    /// `true` once the application image controls the console.
    #[must_use]
    pub const fn is_application(self) -> bool {
        matches!(self, Self::AppStartup | Self::AppMain)
    }
}

impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unknown => "unknown",
            Self::Rom => "rom",
            Self::Bootloader => "bootloader",
            Self::Handoff => "handoff",
            Self::AppStartup => "app startup",
            Self::AppMain => "app main",
        })
    }
}

/// How far a log line supports a fact or finding. Never a probability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Confidence {
    /// The application could have printed this, or the evidence is thin.
    Low,
    /// Seen where the genuine message belongs, but the text is not authenticated.
    Medium,
    /// ROM output of the first boot in a capture that began before reset, or a property
    /// of the capture itself.
    High,
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// Upper bound that the stage puts on a fact's confidence.
pub(crate) const fn stage_cap(stage: Stage, security_claim: bool) -> Confidence {
    match stage {
        Stage::Rom => Confidence::High,
        Stage::Bootloader | Stage::Handoff => Confidence::Medium,
        Stage::AppStartup if !security_claim => Confidence::Medium,
        Stage::AppStartup | Stage::AppMain | Stage::Unknown => Confidence::Low,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stages_are_ordered() {
        let order = [
            Stage::Unknown,
            Stage::Rom,
            Stage::Bootloader,
            Stage::Handoff,
            Stage::AppStartup,
            Stage::AppMain,
        ];
        for pair in order.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        assert!(Stage::AppStartup.is_application() && Stage::AppMain.is_application());
        assert!(!Stage::Handoff.is_application());
    }

    #[test]
    fn security_claims_drop_once_the_app_starts() {
        assert_eq!(stage_cap(Stage::Handoff, true), Confidence::Medium);
        assert_eq!(stage_cap(Stage::AppStartup, true), Confidence::Low);
        assert_eq!(stage_cap(Stage::AppStartup, false), Confidence::Medium);
        assert_eq!(stage_cap(Stage::AppMain, false), Confidence::Low);
        assert_eq!(stage_cap(Stage::Unknown, false), Confidence::Low);
    }

    #[test]
    fn confidence_order() {
        assert!(Confidence::Low < Confidence::Medium && Confidence::Medium < Confidence::High);
    }
}
