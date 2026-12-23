//! Matching of inventory entries against advisories.

use core::fmt;
use core::ops::ControlFlow;

use crate::error::{Error, VersionError, WorkBudgetExhausted};
use crate::range::{evaluate_semver_events, RangeHit, RangeVerdict};
use crate::record::{Advisory, Affected, PackageVersion, Range, RangeType};
use crate::semver::Version;

/// Ecosystems whose `ECOSYSTEM` ranges are evaluated with SemVer precedence by default.
///
/// The evidence for each entry is listed in `docs/design.md`.
pub const DEFAULT_SEMVER_ECOSYSTEMS: &[&str] = &["crates.io", "npm", "Go", "SwiftURL"];

/// Default value of [`MatchConfig::work_budget`].
pub const DEFAULT_WORK_BUDGET: u64 = 1_000_000;

/// Caller configuration for matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct MatchConfig<'c> {
    /// Evaluate withdrawn advisories instead of skipping them. Default: `false`.
    pub include_withdrawn: bool,
    /// Ecosystem strings (byte-exact) whose `ECOSYSTEM` ranges and enumerated versions are
    /// compared with SemVer precedence. Default: [`DEFAULT_SEMVER_ECOSYSTEMS`]. `SEMVER`
    /// ranges do not consult this list. Its length is not charged to the work budget.
    pub semver_ecosystems: &'c [&'c str],
    /// Upper bound on work units for one call. One unit is charged per inventory entry, per
    /// (package, advisory) pair, per `affected` entry visited, per range plus one per event,
    /// and per enumerated version. Comparing the inventory strings costs one more unit per
    /// full 256 bytes of ecosystem plus name (per `affected` entry) and of version (per
    /// enumerated version). Default: [`DEFAULT_WORK_BUDGET`].
    pub work_budget: u64,
}

impl<'c> MatchConfig<'c> {
    /// Creates the default configuration.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            include_withdrawn: false,
            semver_ecosystems: DEFAULT_SEMVER_ECOSYSTEMS,
            work_budget: DEFAULT_WORK_BUDGET,
        }
    }

    /// Sets whether withdrawn advisories are evaluated.
    #[must_use]
    pub const fn with_withdrawn(mut self, include: bool) -> Self {
        self.include_withdrawn = include;
        self
    }

    /// Replaces the list of ecosystems whose `ECOSYSTEM` ranges use SemVer precedence.
    #[must_use]
    pub const fn with_semver_ecosystems(mut self, ecosystems: &'c [&'c str]) -> Self {
        self.semver_ecosystems = ecosystems;
        self
    }

    /// Sets the work budget.
    #[must_use]
    pub const fn with_work_budget(mut self, units: u64) -> Self {
        self.work_budget = units;
        self
    }
}

impl Default for MatchConfig<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// Why a package is considered affected.
///
/// Ranges are checked before the enumerated versions of the same `affected` entry, because
/// a range also explains the bounds. This does not change whether the package is affected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Evidence<'a> {
    /// The version lies inside a range.
    Range {
        /// Index into [`Advisory::affected`].
        affected_index: usize,
        /// Index into [`crate::Affected::ranges`].
        range_index: usize,
        /// Type of the matching range.
        range_type: RangeType<'a>,
        /// Bounds that explain the match.
        hit: RangeHit<'a>,
    },
    /// The version is enumerated in `versions`: byte-exact, or equal in SemVer precedence
    /// for an ecosystem in [`MatchConfig::semver_ecosystems`].
    VersionList {
        /// Index into [`Advisory::affected`].
        affected_index: usize,
        /// Index into [`crate::Affected::versions`].
        version_index: usize,
    },
}

/// Why an `affected` entry could not be decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum IndeterminateReason {
    /// `GIT` ranges need the repository's commit graph.
    GitRange,
    /// The range type is not defined by the schema version this crate follows.
    UnknownRangeType,
    /// An `ECOSYSTEM` range for an ecosystem whose version ordering is not implemented.
    UnsupportedEcosystemOrdering,
    /// The entry names the package but has neither ranges nor enumerated versions.
    NoVersionData,
    /// The package names match, but only one of the two ecosystem strings has a `:` suffix
    /// (`Debian` and `Debian:12`). The entry was not evaluated any further.
    EcosystemSuffix,
    /// The package version or the range data is invalid.
    Invalid(Error),
}

impl fmt::Display for IndeterminateReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GitRange => f.write_str("GIT range needs the commit graph"),
            Self::UnknownRangeType => f.write_str("unknown range type"),
            Self::UnsupportedEcosystemOrdering => {
                f.write_str("version ordering of this ecosystem is not implemented")
            }
            Self::NoVersionData => f.write_str("entry has no ranges and no versions"),
            Self::EcosystemSuffix => f.write_str("only one ecosystem string has a suffix"),
            Self::Invalid(error) => write!(f, "invalid data: {error}"),
        }
    }
}

/// The first range or `affected` entry that could not be decided for a package that was not
/// otherwise found to be affected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Indeterminate<'a> {
    /// Index into [`Advisory::affected`].
    pub affected_index: usize,
    /// Index into [`crate::Affected::ranges`]; `None` if the entry as a whole, not one of its
    /// ranges, could not be decided.
    pub range_index: Option<usize>,
    /// Type of that range.
    pub range_type: Option<RangeType<'a>>,
    /// Why it could not be evaluated.
    pub reason: IndeterminateReason,
}

/// Result of evaluating one advisory for one package version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Verdict<'a> {
    /// No `affected` entry names the package. Ecosystem and name are compared byte-exactly,
    /// so this is also the result if the two sides spell the same package differently, for
    /// example because a name was not normalized. The one exception is a `:` suffix on only
    /// one ecosystem string; see [`IndeterminateReason::EcosystemSuffix`].
    NotApplicable,
    /// The advisory names the package but is withdrawn, and withdrawn advisories are not
    /// included.
    Withdrawn,
    /// The package version is affected.
    Affected(Evidence<'a>),
    /// Every range was evaluated and neither they nor the enumerated versions match.
    NotAffected,
    /// No match was found, but at least one range or entry could not be decided.
    Indeterminate(Indeterminate<'a>),
}

/// The part of a [`Verdict`] that is reported as a [`Finding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Outcome<'a> {
    /// The package version is affected.
    Affected(Evidence<'a>),
    /// It could not be determined whether the package version is affected.
    Indeterminate(Indeterminate<'a>),
}

/// One reported (package, advisory) pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding<'a> {
    /// Index into the inventory slice.
    pub package_index: usize,
    /// Index into the advisory slice.
    pub advisory_index: usize,
    /// Advisory identifier.
    pub advisory_id: &'a str,
    /// Opaque severity label of the advisory, passed through.
    pub severity: Option<&'a str>,
    /// `true` if the advisory is withdrawn (only with [`MatchConfig::include_withdrawn`]).
    pub withdrawn: bool,
    /// What was found.
    pub outcome: Outcome<'a>,
}

impl<'a> Finding<'a> {
    /// `true` if the package is affected, `false` if the result is indeterminate.
    #[must_use]
    pub const fn is_affected(&self) -> bool {
        matches!(self.outcome, Outcome::Affected(_))
    }

    /// The fixed version closing the matched interval, if the record names one.
    ///
    /// This is a hint: the version is not checked against other ranges or advisories.
    /// `None` for matches through the enumerated versions, which carry no bounds.
    #[must_use]
    pub const fn fixed_hint(&self) -> Option<&'a str> {
        match self.outcome {
            Outcome::Affected(Evidence::Range { hit, .. }) => hit.fixed_hint(),
            Outcome::Affected(Evidence::VersionList { .. }) | Outcome::Indeterminate(_) => None,
        }
    }
}

/// Why matching ended before all pairs were evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StopReason {
    /// [`MatchConfig::work_budget`] would have been exceeded.
    WorkBudgetExhausted,
    /// The callback returned [`ControlFlow::Break`].
    CallerStopped,
}

/// Counters for one matching run. All counters saturate.
///
/// A pair is one (package, advisory) combination.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Summary {
    /// Inventory entries compared with every advisory.
    pub packages_completed: u32,
    /// Inventory entries with at least one [`Outcome::Affected`] finding.
    pub packages_affected: u32,
    /// Pairs with a verdict, including those where the advisory does not name the package.
    pub pairs_evaluated: u32,
    /// Pairs with [`Verdict::Affected`].
    pub affected: u32,
    /// Pairs with [`Verdict::Indeterminate`].
    pub indeterminate: u32,
    /// Pairs with [`Verdict::NotAffected`].
    pub not_affected: u32,
    /// Pairs with [`Verdict::Withdrawn`].
    pub withdrawn_skipped: u32,
    /// Why the run ended early, if it did. The counters then cover only part of the input.
    pub stop: Option<StopReason>,
}

impl Summary {
    /// `true` if every pair was evaluated. If `false`, packages without findings must not
    /// be treated as unaffected.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.stop.is_none()
    }
}

/// Fixed-capacity storage for findings. When full, further findings are counted but not
/// stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingBuffer<'a, const N: usize> {
    slots: [Option<Finding<'a>>; N],
    len: usize,
    dropped: u32,
}

impl<'a, const N: usize> FindingBuffer<'a, N> {
    /// Creates an empty buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; N],
            len: 0,
            dropped: 0,
        }
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if no finding is stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Number of findings that did not fit (saturating).
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Stored findings in the order they were reported.
    pub fn iter(&self) -> impl Iterator<Item = &Finding<'a>> + '_ {
        self.slots.iter().flatten()
    }

    fn push(&mut self, finding: Finding<'a>) {
        match self.slots.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(finding);
                self.len += 1;
            }
            None => bump(&mut self.dropped),
        }
    }
}

impl<const N: usize> Default for FindingBuffer<'_, N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Remaining work units of one call.
struct Budget {
    remaining: u64,
}

impl Budget {
    fn charge(&mut self, units: usize) -> Result<(), WorkBudgetExhausted> {
        let units = u64::try_from(units).unwrap_or(u64::MAX);
        self.remaining = self.remaining.checked_sub(units).ok_or(WorkBudgetExhausted)?;
        Ok(())
    }
}

/// Work units for comparing `len` bytes beyond the unit already charged for the comparison.
const fn extra_units(len: usize) -> usize {
    len / 256
}

fn bump(counter: &mut u32) {
    *counter = counter.saturating_add(1);
}

/// Evaluates one advisory for one package version.
///
/// A match in any range or in the enumerated versions of any `affected` entry naming the
/// package gives [`Verdict::Affected`], even if other ranges cannot be evaluated. Without a
/// match, a single range that cannot be evaluated makes the result
/// [`Verdict::Indeterminate`]. So does an entry without ranges if it also lists no versions,
/// or if the package version is too malformed to be compared with the listed ones,
/// and an entry whose ecosystem differs only by a `:` suffix on one side.
///
/// # Errors
///
/// [`WorkBudgetExhausted`] if [`MatchConfig::work_budget`] would be exceeded.
pub fn evaluate_advisory<'a>(
    advisory: &Advisory<'a>,
    item: &PackageVersion<'_>,
    config: &MatchConfig<'_>,
) -> Result<Verdict<'a>, WorkBudgetExhausted> {
    let mut budget = Budget {
        remaining: config.work_budget,
    };
    let version = Version::parse(item.version);
    evaluate_pair(advisory, item, &version, config, &mut budget)
}

/// Matches every inventory entry against every advisory and reports each affected or
/// indeterminate pair to `on_finding`, ordered by package and then by advisory.
///
/// Returning [`ControlFlow::Break`] from the callback stops the run; the finding just
/// delivered is included in the counters. Check [`Summary::stop`] before treating packages
/// without findings as unaffected.
pub fn match_inventory<'a, F>(
    inventory: &[PackageVersion<'_>],
    advisories: &[Advisory<'a>],
    config: &MatchConfig<'_>,
    mut on_finding: F,
) -> Summary
where
    F: FnMut(&Finding<'a>) -> ControlFlow<()>,
{
    let mut summary = Summary::default();
    let mut budget = Budget {
        remaining: config.work_budget,
    };
    for (package_index, item) in inventory.iter().enumerate() {
        if budget.charge(1).is_err() {
            summary.stop = Some(StopReason::WorkBudgetExhausted);
            return summary;
        }
        let version = Version::parse(item.version);
        let mut package_affected = false;
        for (advisory_index, advisory) in advisories.iter().enumerate() {
            let Ok(verdict) = evaluate_pair(advisory, item, &version, config, &mut budget) else {
                summary.stop = Some(StopReason::WorkBudgetExhausted);
                return summary;
            };
            bump(&mut summary.pairs_evaluated);
            let outcome = match verdict {
                Verdict::NotApplicable => continue,
                Verdict::Withdrawn => {
                    bump(&mut summary.withdrawn_skipped);
                    continue;
                }
                Verdict::NotAffected => {
                    bump(&mut summary.not_affected);
                    continue;
                }
                Verdict::Affected(evidence) => {
                    bump(&mut summary.affected);
                    if !package_affected {
                        package_affected = true;
                        bump(&mut summary.packages_affected);
                    }
                    Outcome::Affected(evidence)
                }
                Verdict::Indeterminate(detail) => {
                    bump(&mut summary.indeterminate);
                    Outcome::Indeterminate(detail)
                }
            };
            let finding = Finding {
                package_index,
                advisory_index,
                advisory_id: advisory.id,
                severity: advisory.severity,
                withdrawn: advisory.is_withdrawn(),
                outcome,
            };
            if on_finding(&finding).is_break() {
                summary.stop = Some(StopReason::CallerStopped);
                return summary;
            }
        }
        bump(&mut summary.packages_completed);
    }
    summary
}

/// Runs [`match_inventory`] and appends the findings to `buffer`.
///
/// The returned counters cover all findings, including those that did not fit
/// ([`FindingBuffer::dropped`]).
pub fn collect_findings<'a, const N: usize>(
    inventory: &[PackageVersion<'_>],
    advisories: &[Advisory<'a>],
    config: &MatchConfig<'_>,
    buffer: &mut FindingBuffer<'a, N>,
) -> Summary {
    match_inventory(inventory, advisories, config, |finding| {
        buffer.push(*finding);
        ControlFlow::Continue(())
    })
}

/// Shared by [`evaluate_advisory`] and [`match_inventory`]; `version` is the parse result of
/// `item.version`, so that an inventory entry is parsed only once.
fn evaluate_pair<'a>(
    advisory: &Advisory<'a>,
    item: &PackageVersion<'_>,
    version: &Result<Version<'_>, VersionError>,
    config: &MatchConfig<'_>,
    budget: &mut Budget,
) -> Result<Verdict<'a>, WorkBudgetExhausted> {
    budget.charge(1)?;
    let identity_units = extra_units(item.package.ecosystem.len())
        .saturating_add(extra_units(item.package.name.len()));
    let version_units = extra_units(item.version.len()).saturating_add(1);
    let mut named = false;
    let mut undecided: Option<Indeterminate<'a>> = None;
    for (affected_index, affected) in advisory.affected.iter().enumerate() {
        budget.charge(identity_units.saturating_add(1))?;
        let Some(package) = affected.package else {
            continue;
        };
        let exact = package.names(&item.package);
        if !exact && !package.may_name(&item.package) {
            continue;
        }
        if advisory.is_withdrawn() && !config.include_withdrawn {
            return Ok(Verdict::Withdrawn);
        }
        if !exact {
            undecided = undecided.or(Some(Indeterminate {
                affected_index,
                range_index: None,
                range_type: None,
                reason: IndeterminateReason::EcosystemSuffix,
            }));
            continue;
        }
        named = true;
        let semver_ecosystem = config.semver_ecosystems.contains(&package.ecosystem);
        for (range_index, range) in affected.ranges.iter().enumerate() {
            budget.charge(range.events.len().saturating_add(1))?;
            match evaluate_range(range, semver_ecosystem, version) {
                Ok(RangeVerdict::Affected(hit)) => {
                    return Ok(Verdict::Affected(Evidence::Range {
                        affected_index,
                        range_index,
                        range_type: range.range_type,
                        hit,
                    }));
                }
                Ok(RangeVerdict::NotAffected | RangeVerdict::OutsideLimits) => {}
                Err(reason) => {
                    if undecided.is_none() {
                        undecided = Some(Indeterminate {
                            affected_index,
                            range_index: Some(range_index),
                            range_type: Some(range.range_type),
                            reason,
                        });
                    }
                }
            }
        }
        budget.charge(affected.versions.len().saturating_mul(version_units))?;
        let listed = affected.versions.iter().position(|listed| {
            *listed == item.version || (semver_ecosystem && same_precedence(listed, version))
        });
        if let Some(version_index) = listed {
            return Ok(Verdict::Affected(Evidence::VersionList {
                affected_index,
                version_index,
            }));
        }
        if undecided.is_none() {
            undecided = undecided_entry(affected, semver_ecosystem, version).map(|reason| {
                Indeterminate {
                    affected_index,
                    range_index: None,
                    range_type: None,
                    reason,
                }
            });
        }
    }
    Ok(match undecided {
        Some(detail) => Verdict::Indeterminate(detail),
        None if named => Verdict::NotAffected,
        None => Verdict::NotApplicable,
    })
}

/// `true` if both are valid SemVer and equal in precedence (build metadata ignored).
fn same_precedence(listed: &str, version: &Result<Version<'_>, VersionError>) -> bool {
    match (Version::parse(listed), version) {
        (Ok(listed), Ok(version)) => listed.cmp_precedence(version).is_eq(),
        _ => false,
    }
}

/// Why an entry without a match cannot count as "not affected", apart from its ranges.
///
/// A malformed package version is reported by every range of the entry already, so the
/// second case only decides entries that have no ranges.
fn undecided_entry(
    affected: &Affected<'_>,
    semver_ecosystem: bool,
    version: &Result<Version<'_>, VersionError>,
) -> Option<IndeterminateReason> {
    if affected.ranges.is_empty() && affected.versions.is_empty() {
        return Some(IndeterminateReason::NoVersionData);
    }
    match version {
        // An empty version is missing data in every ecosystem.
        Err(error) if semver_ecosystem || *error == VersionError::Empty => {
            Some(IndeterminateReason::Invalid(Error::PackageVersion(*error)))
        }
        _ => None,
    }
}

/// Evaluates one range, or explains why its ordering or data cannot be used.
fn evaluate_range<'a>(
    range: &Range<'a>,
    semver_ecosystem: bool,
    version: &Result<Version<'_>, VersionError>,
) -> Result<RangeVerdict<'a>, IndeterminateReason> {
    match range.range_type {
        RangeType::Semver => {}
        RangeType::Ecosystem => {
            if !semver_ecosystem {
                return Err(IndeterminateReason::UnsupportedEcosystemOrdering);
            }
        }
        RangeType::Git => return Err(IndeterminateReason::GitRange),
        RangeType::Other(_) => return Err(IndeterminateReason::UnknownRangeType),
    }
    match version {
        Ok(version) => {
            evaluate_semver_events(range.events, version).map_err(IndeterminateReason::Invalid)
        }
        Err(error) => Err(IndeterminateReason::Invalid(Error::PackageVersion(*error))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::range::UpperBound;
    use crate::record::{Event, Package};
    use std::string::ToString;

    const FIXED: &[Event<'static>] = &[Event::Introduced("0"), Event::Fixed("1.0.2")];
    const SEMVER: &[Range<'static>] = &[Range::new(RangeType::Semver, FIXED)];
    const DEMO: Package<'static> = Package::new("crates.io", "demo");
    const AFFECTED: &[Affected<'static>] = &[Affected::new(DEMO, SEMVER, &["9.9.9"])];
    const ADVISORY: Advisory<'static> = Advisory::new("TEST-1", AFFECTED).with_severity("LOW");

    fn item(version: &str) -> PackageVersion<'_> {
        PackageVersion::new("crates.io", "demo", version)
    }

    #[test]
    fn range_match_carries_bounds() {
        assert_eq!(
            evaluate_advisory(&ADVISORY, &item("1.0.1"), &MatchConfig::new()),
            Ok(Verdict::Affected(Evidence::Range {
                affected_index: 0,
                range_index: 0,
                range_type: RangeType::Semver,
                hit: RangeHit {
                    introduced: "0",
                    upper: Some(UpperBound::Fixed("1.0.2")),
                },
            }))
        );
    }

    #[test]
    fn version_list_is_an_alternative_to_ranges() {
        assert_eq!(
            evaluate_advisory(&ADVISORY, &item("9.9.9"), &MatchConfig::new()),
            Ok(Verdict::Affected(Evidence::VersionList {
                affected_index: 0,
                version_index: 0,
            }))
        );
        assert_eq!(
            evaluate_advisory(&ADVISORY, &item("9.9.8"), &MatchConfig::new()),
            Ok(Verdict::NotAffected)
        );
    }

    #[test]
    fn budget_boundary_for_one_pair() {
        // 1 (pair) + 1 (affected entry) + 3 (range with 2 events) + 1 (listed version) = 6.
        let exact = MatchConfig::new().with_work_budget(6);
        let short = MatchConfig::new().with_work_budget(5);
        assert_eq!(
            evaluate_advisory(&ADVISORY, &item("2.0.0"), &exact),
            Ok(Verdict::NotAffected)
        );
        assert_eq!(
            evaluate_advisory(&ADVISORY, &item("2.0.0"), &short),
            Err(WorkBudgetExhausted)
        );
    }

    #[test]
    fn long_strings_cost_extra_units() {
        // Name of 512 bytes: 1 (pair) + 1 + 2 (affected entry) = 4.
        let name = "n".repeat(512);
        let long_name = PackageVersion::new("crates.io", &name, "1.0.0");
        let config = |units| MatchConfig::new().with_work_budget(units);
        assert_eq!(
            evaluate_advisory(&ADVISORY, &long_name, &config(4)),
            Ok(Verdict::NotApplicable)
        );
        assert_eq!(
            evaluate_advisory(&ADVISORY, &long_name, &config(3)),
            Err(WorkBudgetExhausted)
        );
        // Version of 256 bytes: 1 (pair) + 1 (affected entry) + 3 (range) + 2 (listed) = 7.
        let version = "9".repeat(256);
        assert!(evaluate_advisory(&ADVISORY, &item(&version), &config(7)).is_ok());
        assert_eq!(
            evaluate_advisory(&ADVISORY, &item(&version), &config(6)),
            Err(WorkBudgetExhausted)
        );
    }

    #[test]
    fn budget_charge_is_exact_and_never_underflows() {
        let mut budget = Budget { remaining: 3 };
        assert_eq!(budget.charge(0), Ok(()));
        assert_eq!(budget.charge(3), Ok(()));
        assert_eq!(budget.charge(1), Err(WorkBudgetExhausted));
        assert_eq!(budget.charge(usize::MAX), Err(WorkBudgetExhausted));
        assert_eq!(budget.remaining, 0);
    }

    #[test]
    fn counters_saturate() {
        let mut counter = u32::MAX - 1;
        bump(&mut counter);
        bump(&mut counter);
        assert_eq!(counter, u32::MAX);
    }

    #[test]
    fn default_config_matches_new() {
        let config = MatchConfig::default();
        assert_eq!(config, MatchConfig::new());
        assert!(!config.include_withdrawn);
        assert_eq!(config.semver_ecosystems, DEFAULT_SEMVER_ECOSYSTEMS);
        assert_eq!(config.work_budget, DEFAULT_WORK_BUDGET);
    }

    #[test]
    fn buffer_capacity_boundaries() {
        let finding = Finding {
            package_index: 0,
            advisory_index: 0,
            advisory_id: "TEST-1",
            severity: None,
            withdrawn: false,
            outcome: Outcome::Affected(Evidence::VersionList {
                affected_index: 0,
                version_index: 0,
            }),
        };
        let mut none: FindingBuffer<'_, 0> = FindingBuffer::new();
        none.push(finding);
        assert!(none.is_empty());
        assert_eq!(none.dropped(), 1);

        let mut two: FindingBuffer<'_, 2> = FindingBuffer::default();
        for package_index in 0..3 {
            two.push(Finding {
                package_index,
                ..finding
            });
        }
        assert_eq!(two.len(), 2);
        assert_eq!(two.dropped(), 1);
        assert!(two.iter().map(|f| f.package_index).eq(0..2));
    }

    #[test]
    fn reason_display_includes_the_cause() {
        assert_eq!(
            IndeterminateReason::Invalid(Error::NoIntroducedEvent).to_string(),
            "invalid data: range has no introduced event"
        );
        assert_eq!(
            IndeterminateReason::GitRange.to_string(),
            "GIT range needs the commit graph"
        );
    }
}
