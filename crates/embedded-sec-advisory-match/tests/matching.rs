//! Advisory and inventory matching through the public API. All records are synthetic.

use core::ops::ControlFlow;

use embedded_sec_advisory_match::{
    collect_findings, evaluate_advisory, match_inventory, Advisory, Affected, Error, Event,
    Evidence, Finding, FindingBuffer, IndeterminateReason, MatchConfig, Outcome, Package,
    PackageVersion, Range, RangeType, StopReason, UpperBound, Verdict, VersionError,
    VersionPart, WorkBudgetExhausted,
};

const FIXED_1_0_2: &[Event<'static>] = &[Event::Introduced("0"), Event::Fixed("1.0.2")];
const LAST_2_1_214: &[Event<'static>] =
    &[Event::Introduced("0"), Event::LastAffected("2.1.214")];
const FIXED_3_2_5: &[Event<'static>] = &[Event::Introduced("3.0.0"), Event::Fixed("3.2.5")];

const SEMVER_RANGES: &[Range<'static>] = &[
    Range::new(RangeType::Semver, FIXED_1_0_2),
    Range::new(RangeType::Semver, FIXED_3_2_5),
];
const ECOSYSTEM_RANGE: &[Range<'static>] = &[Range::new(RangeType::Ecosystem, LAST_2_1_214)];
const GIT_RANGE: &[Range<'static>] = &[Range::new(
    RangeType::Git,
    &[Event::Introduced("0"), Event::Fixed("0123456789012345678901234567890123456789")],
)];

const CRATE_AFFECTED: &[Affected<'static>] =
    &[Affected::new(Package::new("crates.io", "demo"), SEMVER_RANGES, &[])];
const CRATE_ADVISORY: Advisory<'static> =
    Advisory::new("TEST-CRATE", CRATE_AFFECTED).with_severity("HIGH");
const WITHDRAWN: Advisory<'static> =
    Advisory::new("TEST-WITHDRAWN", CRATE_AFFECTED).with_withdrawn("2026-01-01T00:00:00Z");

const PYPI_AFFECTED: &[Affected<'static>] =
    &[Affected::new(Package::new("PyPI", "demo"), ECOSYSTEM_RANGE, &["2.0", "2.1.214"])];
const PYPI_ADVISORY: Advisory<'static> = Advisory::new("TEST-PYPI", PYPI_AFFECTED);

fn demo(version: &str) -> PackageVersion<'_> {
    PackageVersion::new("crates.io", "demo", version)
}

fn evaluate<'a>(advisory: &Advisory<'a>, item: &PackageVersion<'_>) -> Verdict<'a> {
    evaluate_advisory(advisory, item, &MatchConfig::new()).unwrap()
}

fn reason(verdict: Verdict<'_>) -> Option<IndeterminateReason> {
    match verdict {
        Verdict::Indeterminate(detail) => Some(detail.reason),
        _ => None,
    }
}

#[test]
fn any_of_several_ranges_can_match() {
    let Verdict::Affected(Evidence::Range { range_index, range_type, hit, .. }) =
        evaluate(&CRATE_ADVISORY, &demo("3.1.0"))
    else {
        panic!("3.1.0 should match the second range");
    };
    assert_eq!(range_index, 1);
    assert_eq!(range_type, RangeType::Semver);
    assert_eq!(hit.introduced, "3.0.0");
    assert_eq!(hit.upper, Some(UpperBound::Fixed("3.2.5")));
    assert_eq!(evaluate(&CRATE_ADVISORY, &demo("2.0.0")), Verdict::NotAffected);
}

#[test]
fn package_identity_is_exact() {
    for item in [
        PackageVersion::new("npm", "demo", "1.0.0"),
        PackageVersion::new("crates.io", "Demo", "1.0.0"),
        PackageVersion::new("crates.io-other", "demo", "1.0.0"),
    ] {
        assert_eq!(evaluate(&CRATE_ADVISORY, &item), Verdict::NotApplicable, "{item:?}");
    }
}

#[test]
fn wildcard_name_covers_the_ecosystem() {
    const ANY: &[Affected<'static>] =
        &[Affected::new(Package::new("crates.io", "*"), SEMVER_RANGES, &[])];
    let advisory = Advisory::new("TEST-ANY", ANY);
    let item = PackageVersion::new("crates.io", "anything", "1.0.0");
    assert!(matches!(evaluate(&advisory, &item), Verdict::Affected(_)));
}

#[test]
fn ecosystem_range_uses_semver_only_for_listed_ecosystems() {
    const NPM: &[Affected<'static>] =
        &[Affected::new(Package::new("npm", "demo"), ECOSYSTEM_RANGE, &[])];
    let npm = Advisory::new("TEST-NPM", NPM);
    let at_bound = PackageVersion::new("npm", "demo", "2.1.214");
    let above = PackageVersion::new("npm", "demo", "2.1.215");
    assert!(matches!(evaluate(&npm, &at_bound), Verdict::Affected(_)));
    assert_eq!(evaluate(&npm, &above), Verdict::NotAffected);

    let strict = MatchConfig::new().with_semver_ecosystems(&[]);
    assert_eq!(
        reason(evaluate_advisory(&npm, &at_bound, &strict).unwrap()),
        Some(IndeterminateReason::UnsupportedEcosystemOrdering)
    );
}

#[test]
fn unsupported_ecosystem_is_indeterminate_unless_enumerated() {
    let unlisted = PackageVersion::new("PyPI", "demo", "2.1.0");
    assert_eq!(
        reason(evaluate(&PYPI_ADVISORY, &unlisted)),
        Some(IndeterminateReason::UnsupportedEcosystemOrdering)
    );
    // "2.0" is not SemVer, but it is enumerated.
    let listed = PackageVersion::new("PyPI", "demo", "2.0");
    assert!(matches!(
        evaluate(&PYPI_ADVISORY, &listed),
        Verdict::Affected(Evidence::VersionList { version_index: 0, .. })
    ));
}

#[test]
fn git_and_unknown_ranges_are_indeterminate() {
    const GIT: &[Affected<'static>] =
        &[Affected::new(Package::new("crates.io", "demo"), GIT_RANGE, &["1.0.0"])];
    const OTHER_RANGE: &[Range<'static>] =
        &[Range::new(RangeType::Other("CALVER"), FIXED_1_0_2)];
    const OTHER: &[Affected<'static>] =
        &[Affected::new(Package::new("crates.io", "demo"), OTHER_RANGE, &[])];
    let git = Advisory::new("TEST-GIT", GIT);
    let other = Advisory::new("TEST-OTHER", OTHER);
    assert_eq!(
        reason(evaluate(&git, &demo("1.0.1"))),
        Some(IndeterminateReason::GitRange)
    );
    assert!(matches!(evaluate(&git, &demo("1.0.0")), Verdict::Affected(_)));
    assert_eq!(
        reason(evaluate(&other, &demo("1.0.0"))),
        Some(IndeterminateReason::UnknownRangeType)
    );
}

#[test]
fn entry_without_package_never_applies() {
    const NO_PACKAGE: &[Affected<'static>] = &[Affected::without_package(GIT_RANGE, &["1.0.0"])];
    let advisory = Advisory::new("TEST-NO-PACKAGE", NO_PACKAGE);
    assert_eq!(evaluate(&advisory, &demo("1.0.0")), Verdict::NotApplicable);
}

#[test]
fn definite_match_wins_over_an_indeterminate_range() {
    const MIXED_RANGES: &[Range<'static>] = &[
        Range::new(RangeType::Git, FIXED_1_0_2),
        Range::new(RangeType::Semver, FIXED_1_0_2),
    ];
    const MIXED: &[Affected<'static>] =
        &[Affected::new(Package::new("crates.io", "demo"), MIXED_RANGES, &[])];
    let advisory = Advisory::new("TEST-MIXED", MIXED);
    assert!(matches!(evaluate(&advisory, &demo("1.0.1")), Verdict::Affected(_)));
    // Without a match, the range that could not be evaluated is reported.
    let Verdict::Indeterminate(detail) = evaluate(&advisory, &demo("1.0.2")) else {
        panic!("1.0.2 should be indeterminate");
    };
    assert_eq!((detail.affected_index, detail.range_index), (0, Some(0)));
    assert_eq!(detail.range_type, Some(RangeType::Git));
}

#[test]
fn malformed_data_is_indeterminate() {
    for (version, error) in [
        ("1.0", VersionError::CoreComponentCount),
        ("", VersionError::Empty),
    ] {
        assert_eq!(
            reason(evaluate(&CRATE_ADVISORY, &demo(version))),
            Some(IndeterminateReason::Invalid(Error::PackageVersion(error))),
            "{version:?}"
        );
    }

    const NO_START: &[Range<'static>] =
        &[Range::new(RangeType::Semver, &[Event::Fixed("1.0.0")])];
    const BROKEN: &[Affected<'static>] =
        &[Affected::new(Package::new("crates.io", "demo"), NO_START, &[])];
    assert_eq!(
        reason(evaluate(&Advisory::new("TEST-BROKEN", BROKEN), &demo("2.0.0"))),
        Some(IndeterminateReason::Invalid(Error::NoIntroducedEvent))
    );
}

#[test]
fn entry_without_ranges_and_versions_is_indeterminate() {
    const EMPTY: &[Affected<'static>] =
        &[Affected::new(Package::new("crates.io", "demo"), &[], &[])];
    let advisory = Advisory::new("TEST-EMPTY", EMPTY);
    let Verdict::Indeterminate(detail) = evaluate(&advisory, &demo("1.0.0")) else {
        panic!("an entry without version data should be indeterminate");
    };
    assert_eq!(detail.reason, IndeterminateReason::NoVersionData);
    assert_eq!((detail.range_index, detail.range_type), (None, None));
}

#[test]
fn ecosystem_suffix_on_one_side_only_is_indeterminate() {
    const SCOPED: &[Affected<'static>] =
        &[Affected::new(Package::new("Debian:12", "demo"), &[], &["1.0-1"])];
    const UNSCOPED: &[Affected<'static>] =
        &[Affected::new(Package::new("Debian", "demo"), &[], &["1.0-1"])];
    let scoped = Advisory::new("TEST-SCOPED", SCOPED);
    let unscoped = Advisory::new("TEST-UNSCOPED", UNSCOPED);

    for (advisory, ecosystem) in [(&scoped, "Debian"), (&unscoped, "Debian:12")] {
        let item = PackageVersion::new(ecosystem, "demo", "1.0-1");
        let Verdict::Indeterminate(detail) = evaluate(advisory, &item) else {
            panic!("{ecosystem}: a suffix on one side only should be indeterminate");
        };
        assert_eq!(detail.reason, IndeterminateReason::EcosystemSuffix);
        assert_eq!((detail.range_index, detail.range_type), (None, None));
    }

    let same = PackageVersion::new("Debian:12", "demo", "1.0-1");
    assert!(matches!(evaluate(&scoped, &same), Verdict::Affected(_)));
    // Another release, or a string that is a prefix without a `:` boundary.
    for ecosystem in ["Debian:11", "Debian:1", "Debian:120", "Debia", "DebianX"] {
        let item = PackageVersion::new(ecosystem, "demo", "1.0-1");
        assert_eq!(evaluate(&scoped, &item), Verdict::NotApplicable, "{ecosystem}");
    }
    let other = PackageVersion::new("Debian", "other", "1.0-1");
    assert_eq!(evaluate(&scoped, &other), Verdict::NotApplicable);
}

#[test]
fn ecosystem_suffix_does_not_hide_other_entries() {
    const BOTH: &[Affected<'static>] = &[
        Affected::new(Package::new("Debian:12", "demo"), &[], &["1.0-1"]),
        Affected::new(Package::new("Debian", "demo"), &[], &["1.0-2"]),
    ];
    let advisory = Advisory::new("TEST-BOTH", BOTH);
    let unscoped = |version| PackageVersion::new("Debian", "demo", version);
    // The exact entry is still evaluated and can match.
    assert!(matches!(
        evaluate(&advisory, &unscoped("1.0-2")),
        Verdict::Affected(Evidence::VersionList { affected_index: 1, .. })
    ));
    // If it does not match, the undecided entry prevents `NotAffected`.
    let undecided = evaluate(&advisory, &unscoped("1.0-3"));
    assert_eq!(reason(undecided), Some(IndeterminateReason::EcosystemSuffix));
}

#[test]
fn enumerated_versions_without_ranges() {
    const LISTED: &[Affected<'static>] = &[
        Affected::new(Package::new("crates.io", "demo"), &[], &["1.0.0", "1.1.0+a"]),
        Affected::new(Package::new("PyPI", "demo"), &[], &["1.0.0"]),
    ];
    let advisory = Advisory::new("TEST-LISTED", LISTED);
    // Build metadata does not distinguish versions in a SemVer ecosystem.
    for version in ["1.0.0", "1.0.0+build", "1.1.0", "1.1.0+b"] {
        let verdict = evaluate(&advisory, &demo(version));
        assert!(matches!(verdict, Verdict::Affected(_)), "{version}: {verdict:?}");
    }
    for version in ["1.0.0-rc.1", "1.0.1"] {
        assert_eq!(evaluate(&advisory, &demo(version)), Verdict::NotAffected, "{version}");
    }
    // A malformed version cannot be shown to differ from the listed ones.
    assert_eq!(
        reason(evaluate(&advisory, &demo("v1.0.0"))),
        Some(IndeterminateReason::Invalid(Error::PackageVersion(
            VersionError::InvalidCharacter(VersionPart::Major)
        )))
    );
    // Other ecosystems compare bytes, but an empty version is still missing data.
    let pypi = |version| evaluate(&advisory, &PackageVersion::new("PyPI", "demo", version));
    assert!(matches!(pypi("1.0.0"), Verdict::Affected(_)));
    assert_eq!(pypi("1.0"), Verdict::NotAffected);
    assert_eq!(
        reason(pypi("")),
        Some(IndeterminateReason::Invalid(Error::PackageVersion(VersionError::Empty)))
    );
}

#[test]
fn withdrawn_advisories_are_skipped_unless_requested() {
    assert_eq!(evaluate(&WITHDRAWN, &demo("1.0.0")), Verdict::Withdrawn);
    // A withdrawn advisory for another package is not counted as skipped.
    let unrelated = PackageVersion::new("crates.io", "unrelated", "1.0.0");
    assert_eq!(evaluate(&WITHDRAWN, &unrelated), Verdict::NotApplicable);

    let inventory = [demo("1.0.0")];
    let advisories = [WITHDRAWN];
    let mut buffer: FindingBuffer<'_, 2> = FindingBuffer::new();
    let summary = collect_findings(&inventory, &advisories, &MatchConfig::new(), &mut buffer);
    assert!(buffer.is_empty());
    assert_eq!((summary.withdrawn_skipped, summary.affected), (1, 0));

    let config = MatchConfig::new().with_withdrawn(true);
    let summary = collect_findings(&inventory, &advisories, &config, &mut buffer);
    assert_eq!((summary.withdrawn_skipped, summary.affected), (0, 1));
    assert!(buffer.iter().all(|finding| finding.withdrawn));
    assert_eq!(buffer.len(), 1);
}

#[test]
fn summary_and_findings_for_a_small_inventory() {
    let inventory = [
        demo("1.0.1"),
        demo("2.0.0"),
        PackageVersion::new("PyPI", "demo", "2.1.0"),
        PackageVersion::new("npm", "unlisted", "1.0.0"),
    ];
    let advisories = [CRATE_ADVISORY, PYPI_ADVISORY];
    let mut buffer: FindingBuffer<'_, 4> = FindingBuffer::new();
    let summary = collect_findings(&inventory, &advisories, &MatchConfig::new(), &mut buffer);

    assert!(summary.is_complete());
    assert_eq!(summary.packages_completed, 4);
    assert_eq!(summary.pairs_evaluated, 8);
    assert_eq!(summary.packages_affected, 1);
    assert_eq!(summary.affected, 1);
    assert_eq!(summary.not_affected, 1);
    assert_eq!(summary.indeterminate, 1);

    let findings: Vec<_> = buffer.iter().collect();
    assert_eq!(findings.len(), 2);
    assert_eq!((findings[0].package_index, findings[0].advisory_index), (0, 0));
    assert_eq!(findings[0].advisory_id, "TEST-CRATE");
    assert_eq!(findings[0].severity, Some("HIGH"));
    assert_eq!(findings[0].fixed_hint(), Some("1.0.2"));
    assert!(findings[0].is_affected());
    assert_eq!((findings[1].package_index, findings[1].advisory_index), (2, 1));
    assert!(matches!(findings[1].outcome, Outcome::Indeterminate(_)));
    assert_eq!(findings[1].fixed_hint(), None);
}

#[test]
fn full_buffer_counts_dropped_findings() {
    let inventory = [demo("1.0.0"), demo("1.0.1"), demo("3.0.0")];
    let mut buffer: FindingBuffer<'_, 1> = FindingBuffer::new();
    let summary =
        collect_findings(&inventory, &[CRATE_ADVISORY], &MatchConfig::new(), &mut buffer);
    assert_eq!(summary.affected, 3);
    assert_eq!((buffer.len(), buffer.dropped()), (1, 2));
}

#[test]
fn callback_can_stop_the_run() {
    let inventory = [demo("1.0.0"), demo("1.0.1")];
    let mut seen = 0;
    let summary = match_inventory(&inventory, &[CRATE_ADVISORY], &MatchConfig::new(), |_| {
        seen += 1;
        ControlFlow::Break(())
    });
    assert_eq!(seen, 1);
    assert_eq!(summary.stop, Some(StopReason::CallerStopped));
    assert_eq!((summary.affected, summary.packages_completed), (1, 0));
}

#[test]
fn work_budget_stops_the_run() {
    // Per package: 1 (entry) + 1 (pair) + 1 (affected entry) + 3 (first range, which
    // matches) = 6 units.
    let inventory = [demo("1.0.0"), demo("1.0.1")];
    let run = |units| {
        let config = MatchConfig::new().with_work_budget(units);
        match_inventory(&inventory, &[CRATE_ADVISORY], &config, |_| ControlFlow::Continue(()))
    };
    let complete = run(12);
    assert!(complete.is_complete());
    assert_eq!(complete.affected, 2);

    let partial = run(11);
    assert_eq!(partial.stop, Some(StopReason::WorkBudgetExhausted));
    assert_eq!((partial.affected, partial.packages_completed), (1, 1));

    assert_eq!(run(0).stop, Some(StopReason::WorkBudgetExhausted));
    let zero = MatchConfig::new().with_work_budget(0);
    assert_eq!(
        evaluate_advisory(&CRATE_ADVISORY, &demo("1.0.0"), &zero),
        Err(WorkBudgetExhausted)
    );
}

fn never(finding: &Finding<'_>) -> ControlFlow<()> {
    panic!("no finding expected, got {finding:?}")
}

#[test]
fn empty_inputs_complete_without_findings() {
    let summary = match_inventory(&[], &[CRATE_ADVISORY], &MatchConfig::new(), never);
    assert!(summary.is_complete());
    assert_eq!(summary.packages_completed, 0);
    let summary = match_inventory(&[demo("1.0.0")], &[], &MatchConfig::new(), never);
    assert_eq!((summary.packages_completed, summary.pairs_evaluated), (1, 0));
}
