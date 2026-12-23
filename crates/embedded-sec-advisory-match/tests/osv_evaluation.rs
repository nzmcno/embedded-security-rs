//! Range evaluation: the examples of the OSV schema 1.9.3 and a comparison with a direct
//! transcription of the algorithm it describes.

use embedded_sec_advisory_match::{
    evaluate_semver_events, Error, Event, RangeVerdict, UpperBound, Version, VersionError,
};
use proptest::prelude::*;

fn eval<'a>(events: &[Event<'a>], version: &str) -> Result<RangeVerdict<'a>, Error> {
    evaluate_semver_events(events, &Version::parse(version).unwrap())
}

fn is_affected(events: &[Event<'_>], version: &str) -> bool {
    matches!(eval(events, version), Ok(RangeVerdict::Affected(_)))
}

/// Bounds of the matched interval; panics if the version is not affected.
fn bounds<'a>(events: &[Event<'a>], version: &str) -> (&'a str, Option<UpperBound<'a>>) {
    match eval(events, version) {
        Ok(RangeVerdict::Affected(hit)) => (hit.introduced, hit.upper),
        other => panic!("{version} should be affected, got {other:?}"),
    }
}

#[test]
fn schema_example_unfixed() {
    let events = [Event::Introduced("0")];
    for version in ["0.0.0-0", "0.0.1", "1.0.0", "999.0.0"] {
        assert_eq!(bounds(&events, version), ("0", None), "{version}");
    }
}

#[test]
fn schema_example_fixed() {
    let events = [Event::Introduced("0"), Event::Fixed("1.0.2")];
    let upper = Some(UpperBound::Fixed("1.0.2"));
    // A pre-release of the fixed version sorts below it and is therefore affected.
    for version in ["0.0.0", "1.0.1", "1.0.2-rc.1"] {
        assert_eq!(bounds(&events, version), ("0", upper), "{version}");
    }
    for version in ["1.0.2", "1.0.2+build.7", "1.0.3"] {
        assert_eq!(eval(&events, version), Ok(RangeVerdict::NotAffected), "{version}");
    }
}

#[test]
fn schema_example_multiple_intervals() {
    let events = [
        Event::Introduced("1.0.0"),
        Event::Fixed("1.0.2"),
        Event::Introduced("3.0.0"),
        Event::Fixed("3.2.5"),
    ];
    for version in ["1.0.0", "1.0.1"] {
        assert_eq!(bounds(&events, version), ("1.0.0", Some(UpperBound::Fixed("1.0.2"))));
    }
    for version in ["3.0.0", "3.1.0", "3.2.4"] {
        assert_eq!(bounds(&events, version), ("3.0.0", Some(UpperBound::Fixed("3.2.5"))));
    }
    for version in ["0.9.9", "1.0.0-rc.1", "1.0.2", "2.0.0", "3.2.5", "4.0.0"] {
        assert_eq!(eval(&events, version), Ok(RangeVerdict::NotAffected), "{version}");
    }
}

#[test]
fn schema_example_last_affected_versus_fixed() {
    let last_affected = [Event::Introduced("0"), Event::LastAffected("2.1.214")];
    assert_eq!(
        bounds(&last_affected, "2.1.214"),
        ("0", Some(UpperBound::LastAffected("2.1.214")))
    );
    assert!(!is_affected(&last_affected, "2.1.215"));

    let fixed = [Event::Introduced("0"), Event::Fixed("2.1.214")];
    assert!(is_affected(&fixed, "2.1.213"));
    assert!(!is_affected(&fixed, "2.1.214"));
}

#[test]
fn limit_is_exclusive_and_defaults_to_infinity() {
    let limited = [Event::Introduced("1.0.0"), Event::Limit("2.0.0")];
    assert!(is_affected(&limited, "1.9.9"));
    assert_eq!(eval(&limited, "2.0.0"), Ok(RangeVerdict::OutsideLimits));
    let unlimited = [Event::Introduced("1.0.0")];
    let explicit = [Event::Introduced("1.0.0"), Event::Limit("*")];
    for version in ["0.9.0", "1.0.0", "50.0.0"] {
        assert_eq!(eval(&unlimited, version), eval(&explicit, version), "{version}");
    }
}

#[test]
fn unsorted_events_match_sorted_events() {
    let sorted = [
        Event::Introduced("0"),
        Event::Fixed("1.0.2"),
        Event::Introduced("3.0.0"),
        Event::Fixed("3.2.5"),
    ];
    let shuffled = [sorted[3], sorted[0], sorted[2], sorted[1]];
    for version in ["0.0.1", "1.0.1", "1.0.2", "2.0.0", "3.0.0", "3.2.4", "3.2.5", "4.0.0"] {
        assert_eq!(eval(&shuffled, version), eval(&sorted, version), "{version}");
    }
}

#[test]
fn malformed_event_versions_are_errors() {
    for (bad, error) in [
        ("", VersionError::Empty),
        ("1.0", VersionError::CoreComponentCount),
    ] {
        assert_eq!(
            eval(&[Event::Introduced("0"), Event::Fixed(bad)], "1.0.0"),
            Err(Error::EventVersion { index: 1, error }),
            "{bad:?}"
        );
    }
}

/// The schema's algorithm written out step by step: check the limits, sort the events, then
/// walk them. Ties follow the rule documented on `evaluate_semver_events`.
fn reference(events: &[Event<'_>], version: &Version<'_>) -> bool {
    let limits: Vec<&str> = events
        .iter()
        .filter_map(|event| match event {
            Event::Limit(limit) => Some(*limit),
            _ => None,
        })
        .collect();
    let below_limits = limits.is_empty()
        || limits
            .iter()
            .any(|limit| limit.contains('*') || *version < Version::parse(limit).unwrap());
    if !below_limits {
        return false;
    }

    let mut timeline: Vec<Event<'_>> = events
        .iter()
        .copied()
        .filter(|event| !matches!(event, Event::Limit(_)))
        .collect();
    // `None` ("0") sorts before every version; the sort is stable.
    timeline.sort_by(|left, right| {
        let key = |event: &Event<'_>| matches!(event, Event::LastAffected(_));
        parse_or_zero(left)
            .cmp(&parse_or_zero(right))
            .then(key(left).cmp(&key(right)))
    });

    let mut vulnerable = false;
    for event in &timeline {
        let at = parse_or_zero(event);
        match event {
            Event::Introduced(_) if Some(*version) >= at => vulnerable = true,
            Event::Fixed(_) if Some(*version) >= at => vulnerable = false,
            Event::LastAffected(_) if Some(*version) > at => vulnerable = false,
            _ => {}
        }
    }
    vulnerable
}

fn parse_or_zero<'a>(event: &Event<'a>) -> Option<Version<'a>> {
    match event.version() {
        "0" => None,
        text => Some(Version::parse(text).unwrap()),
    }
}

/// Few distinct versions, so that events often share a version.
fn version_text() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec![
        "0.0.0-0",
        "0.9.0",
        "1.0.0-alpha",
        "1.0.0-rc.1",
        "1.0.0",
        "1.0.0+build",
        "1.0.1",
        "2.0.0-0",
        "2.0.0",
        "10.0.0",
    ])
}

/// A structurally valid range: at least one `introduced`, and not both `fixed` and
/// `last_affected`.
fn valid_events() -> impl Strategy<Value = Vec<Event<'static>>> {
    let introduced = prop_oneof![
        1 => Just(Event::Introduced("0")),
        3 => version_text().prop_map(Event::Introduced),
    ];
    let limit = prop_oneof![
        1 => Just(Event::Limit("*")),
        3 => version_text().prop_map(Event::Limit),
    ];
    (
        prop::collection::vec(introduced, 1..4),
        prop::collection::vec(version_text(), 0..4),
        any::<bool>(),
        prop::collection::vec(limit, 0..3),
    )
        .prop_map(|(mut events, uppers, use_fixed, limits)| {
            events.extend(uppers.into_iter().map(|text| {
                if use_fixed {
                    Event::Fixed(text)
                } else {
                    Event::LastAffected(text)
                }
            }));
            events.extend(limits);
            events
        })
        .prop_shuffle()
}

proptest! {
    #[test]
    fn evaluation_agrees_with_the_reference(events in valid_events(), text in version_text()) {
        let version = Version::parse(text).unwrap();
        let verdict = evaluate_semver_events(&events, &version).unwrap();
        prop_assert_eq!(
            matches!(verdict, RangeVerdict::Affected(_)),
            reference(&events, &version)
        );
    }

    #[test]
    fn reported_bounds_enclose_the_version(events in valid_events(), text in version_text()) {
        let version = Version::parse(text).unwrap();
        if let Ok(RangeVerdict::Affected(hit)) = evaluate_semver_events(&events, &version) {
            if hit.introduced != "0" {
                prop_assert!(Version::parse(hit.introduced).unwrap() <= version);
            }
            match hit.upper {
                Some(UpperBound::Fixed(fixed)) => {
                    prop_assert!(version < Version::parse(fixed).unwrap());
                }
                Some(UpperBound::LastAffected(last)) => {
                    prop_assert!(version <= Version::parse(last).unwrap());
                }
                _ => {}
            }
        }
    }

    #[test]
    fn evaluation_never_panics(
        raw in prop::collection::vec((0u8..4, "[0-9a.*+-]{0,8}"), 0..8),
        text in version_text(),
    ) {
        let events: Vec<Event<'_>> = raw
            .iter()
            .map(|(kind, value)| match *kind {
                0 => Event::Introduced(value),
                1 => Event::Fixed(value),
                2 => Event::LastAffected(value),
                _ => Event::Limit(value),
            })
            .collect();
        let _ = evaluate_semver_events(&events, &Version::parse(text).unwrap());
    }
}
