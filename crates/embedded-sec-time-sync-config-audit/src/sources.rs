//! Time sources: how many there are and how many are authenticated.

use crate::finding::{Finding, FindingKind, Place, Report, Severity, Tally};

/// Servers that a `pool` line counts for: the default of chrony.
pub(crate) const POOL: u32 = 4;

/// Sources that are needed to find a wrong one, by RFC 8633, section 3.2.
const ENOUGH: u32 = 4;

/// Largest correction that still counts as limited, in thousandths of a second: one
/// day. The programs suggest 1000 seconds. The judgement is this crate's own.
pub(crate) const LARGEST_LIMIT: i64 = 86_400_000;

/// How the answers of a source are protected.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protection {
    None,
    /// In a way that does not work well and that has a finding of its own.
    Weak,
    Good,
}

/// What the program does with sources without authentication next to others.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mix {
    /// Uses only authenticated sources, always.
    Required,
    /// Uses only authenticated sources if there is one.
    Preferred,
    /// Uses the others if they agree with the authenticated ones.
    Checked,
    /// Makes no difference.
    Ignored,
}

/// How many sources have to agree. If the setting is there more than once and it is not
/// known which one counts, the values differ.
#[derive(Clone, Copy)]
pub(crate) struct Minimum {
    pub(crate) place: Option<Place>,
    pub(crate) smallest: u32,
    pub(crate) largest: u32,
}

impl Minimum {
    pub(crate) const DEFAULT: Self = Self {
        place: None,
        smallest: 1,
        largest: 1,
    };
}

/// The sources that can be selected.
pub(crate) struct Sources {
    first: Option<(Place, &'static str)>,
    /// Without authentication.
    open: Tally,
    /// Servers behind the lines in `open`.
    open_servers: u32,
    weak_servers: u32,
    good_servers: u32,
    /// Clocks attached to the device.
    clocks: u32,
    /// Lines that name a key.
    pub(crate) keyed: Tally,
}

impl Sources {
    pub(crate) const NONE: Self = Self {
        first: None,
        open: Tally::NONE,
        open_servers: 0,
        weak_servers: 0,
        good_servers: 0,
        clocks: 0,
        keyed: Tally::NONE,
    };

    /// Adds a line that stands for so many servers.
    pub(crate) fn add(
        &mut self,
        place: Place,
        option: &'static str,
        protection: Protection,
        servers: u32,
    ) {
        self.first = self.first.or(Some((place, option)));
        let sum = match protection {
            Protection::None => {
                self.open.add(place, option);
                &mut self.open_servers
            }
            Protection::Weak => &mut self.weak_servers,
            Protection::Good => &mut self.good_servers,
        };
        *sum = sum.saturating_add(servers);
    }

    /// Adds a clock attached to the device.
    pub(crate) fn add_clock(&mut self, place: Place, option: &'static str) {
        self.first = self.first.or(Some((place, option)));
        self.clocks = self.clocks.saturating_add(1);
    }

    const fn authenticated(&self) -> u32 {
        self.weak_servers.saturating_add(self.good_servers)
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.first.is_none()
    }

    /// Whether a source has no authentication.
    pub(crate) const fn has_open(&self) -> bool {
        !self.open.is_empty()
    }

    /// Whether nobody on the way can forge an answer that is used.
    pub(crate) fn is_protected(&self, mix: Mix) -> bool {
        let ignores_open = match mix {
            Mix::Required => true,
            Mix::Preferred => self.authenticated() > 0,
            Mix::Checked | Mix::Ignored => false,
        };
        self.first.is_some() && self.weak_servers == 0 && (self.open.is_empty() || ignores_open)
    }

    /// Reports missing authentication and missing sources.
    pub(crate) fn report(&self, mix: Mix, minimum: Minimum, report: &mut dyn Report) {
        let is_preferred = mix == Mix::Preferred && self.authenticated() > 0;
        let from_network = if mix == Mix::Required || is_preferred {
            self.authenticated()
        } else {
            self.authenticated().saturating_add(self.open_servers)
        };
        let usable = from_network.saturating_add(self.clocks);

        let mut add = |severity, kind| {
            let mut finding = Finding::new(severity, kind);
            if let Some((place, option)) = self.first {
                finding = finding.at(Some(place)).option(option);
            }
            report.add(finding);
        };
        if self.first.is_none() {
            add(Severity::Medium, FindingKind::NoSource);
            return;
        }
        if (1..ENOUGH).contains(&usable) {
            add(Severity::Low, FindingKind::FewSources);
        }
        if usable < minimum.largest.max(1) {
            add(Severity::Medium, FindingKind::NeverSelected);
        }
        if usable >= ENOUGH && minimum.smallest < 2 {
            let finding = Finding::new(Severity::Info, FindingKind::OneIsEnough);
            report.add(finding.at(minimum.place));
        }
        if self.authenticated() == 0 {
            let kind = FindingKind::NoAuthentication;
            self.open.report(Severity::Medium, kind, report);
        } else {
            let severity = match mix {
                Mix::Required | Mix::Preferred => Severity::Info,
                Mix::Checked => Severity::Low,
                Mix::Ignored => Severity::Medium,
            };
            let kind = FindingKind::PartlyAuthenticated;
            self.open.report(severity, kind, report);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Findings;
    use std::vec::Vec;

    const PLACE: Place = Place { file: 0, line: 1 };

    fn kinds(sources: &Sources, mix: Mix, minimum: u32) -> Vec<(Severity, FindingKind)> {
        let mut findings = Findings::<8>::new();
        let minimum = Minimum {
            place: None,
            smallest: minimum,
            largest: minimum,
        };
        sources.report(mix, minimum, &mut findings);
        findings
            .iter()
            .map(|finding| (finding.severity, finding.kind))
            .collect()
    }

    #[test]
    fn mixtures() {
        use FindingKind::*;
        use Severity::{Info, Low, Medium};
        let mut sources = Sources::NONE;
        assert_eq!(kinds(&sources, Mix::Checked, 1), [(Medium, NoSource)]);
        assert!(!sources.is_protected(Mix::Required));

        sources.add(PLACE, "pool", Protection::None, POOL);
        assert_eq!(
            kinds(&sources, Mix::Checked, 1),
            [(Info, OneIsEnough), (Medium, NoAuthentication)]
        );
        assert_eq!(kinds(&sources, Mix::Checked, 2), [(Medium, NoAuthentication)]);
        assert_eq!(
            kinds(&sources, Mix::Checked, 5),
            [(Medium, NeverSelected), (Medium, NoAuthentication)]
        );
        assert_eq!(
            kinds(&sources, Mix::Required, 1),
            [(Medium, NeverSelected), (Medium, NoAuthentication)]
        );
        assert!(!sources.is_protected(Mix::Preferred));

        sources.add(PLACE, "server", Protection::Good, 1);
        assert_eq!(
            kinds(&sources, Mix::Checked, 2),
            [(Low, PartlyAuthenticated)]
        );
        assert_eq!(
            kinds(&sources, Mix::Ignored, 2),
            [(Medium, PartlyAuthenticated)]
        );
        // Only the one with authentication counts.
        assert_eq!(
            kinds(&sources, Mix::Preferred, 1),
            [(Low, FewSources), (Info, PartlyAuthenticated)]
        );
        assert!(sources.is_protected(Mix::Preferred) && !sources.is_protected(Mix::Checked));
        sources.add(PLACE, "server", Protection::Weak, 1);
        assert!(!sources.is_protected(Mix::Preferred));
    }

    #[test]
    fn clocks_need_no_authentication() {
        let mut sources = Sources::NONE;
        sources.add_clock(PLACE, "refclock");
        assert!(sources.is_protected(Mix::Checked) && !sources.is_empty());
        let few = [(Severity::Low, FindingKind::FewSources)];
        assert_eq!(kinds(&sources, Mix::Checked, 1), few);
    }
}
