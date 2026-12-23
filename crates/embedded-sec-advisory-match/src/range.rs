//! Range evaluation following the "Evaluation" section of the OSV schema 1.9.3
//! (<https://ossf.github.io/osv-schema/#evaluation>), for events ordered by SemVer
//! precedence.
//!
//! The schema sorts the events and walks them, setting or clearing a "vulnerable" flag at
//! each event that applies to the version. The flag's final value depends only on the last
//! applicable event, so this module finds that event in one scan, without sorting and
//! without a buffer.

use core::cmp::Ordering;

use crate::error::{Error, VersionError};
use crate::record::{Event, INTRODUCED_ZERO};
use crate::semver::{Version, MAX_VERSION_LEN};

/// The event that ends an affected interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UpperBound<'a> {
    /// First version that is no longer affected (exclusive bound).
    Fixed(&'a str),
    /// Last version known to be affected (inclusive bound).
    LastAffected(&'a str),
}

/// The interval that made a version affected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RangeHit<'a> {
    /// Version of the deciding `introduced` event: the latest one at or below the evaluated
    /// version. May be [`INTRODUCED_ZERO`].
    pub introduced: &'a str,
    /// The first `fixed` or `last_affected` event after `introduced`, if any.
    pub upper: Option<UpperBound<'a>>,
}

impl<'a> RangeHit<'a> {
    /// The fixed version closing this interval, if the record names one.
    #[must_use]
    pub const fn fixed_hint(&self) -> Option<&'a str> {
        match self.upper {
            Some(UpperBound::Fixed(version)) => Some(version),
            Some(UpperBound::LastAffected(_)) | None => None,
        }
    }
}

/// Result of evaluating one range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RangeVerdict<'a> {
    /// The version lies inside the range.
    Affected(RangeHit<'a>),
    /// The version is below every `introduced` event, or a later event cleared it.
    NotAffected,
    /// The range has `limit` events and the version is not below any of them, so the range
    /// does not apply.
    OutsideLimits,
}

/// A point on the version line, including the two special values of the schema.
/// The derived order is `Zero < At(_) < Infinity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Bound<'a> {
    /// `introduced: "0"`: before every version.
    Zero,
    /// A SemVer version.
    At(Version<'a>),
    /// `limit` containing `*`: after every version.
    Infinity,
}

impl<'a> Bound<'a> {
    fn of(event: &Event<'a>) -> Result<Self, VersionError> {
        match *event {
            Event::Introduced(v) if v == INTRODUCED_ZERO => Ok(Self::Zero),
            // The length check keeps the scan for `*` bounded.
            Event::Limit(v) if v.len() <= MAX_VERSION_LEN && v.contains('*') => Ok(Self::Infinity),
            Event::Introduced(v) | Event::Fixed(v) | Event::LastAffected(v) | Event::Limit(v) => {
                Version::parse(v).map(Self::At)
            }
        }
    }

    /// Order of this point relative to `version`.
    fn cmp_version(&self, version: &Version<'_>) -> Ordering {
        match self {
            Self::Zero => Ordering::Less,
            Self::At(own) => own.cmp_precedence(version),
            Self::Infinity => Ordering::Greater,
        }
    }
}

/// Sort position of an event. The derived order compares the fields top to bottom.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Position<'a> {
    bound: Bound<'a>,
    /// Record order breaks ties, like a stable sort.
    index: usize,
}

/// Evaluates the events of one range against `version` using SemVer precedence.
///
/// Events may be in any order. For events at the same version, which the schema's
/// pseudocode leaves open, record order decides, as in a stable sort. So
/// `introduced X, fixed X` is empty, `introduced X, last_affected X` affects only `X`, and
/// `introduced X` recorded after `fixed X` or `last_affected X` starts a new interval at `X`.
///
/// Every event is validated, even those that would not influence the result.
///
/// # Errors
///
/// - [`Error::EventVersion`] if an event is neither valid SemVer nor a special value
///   (`"0"` for `introduced`, a string containing `*` for `limit`).
/// - [`Error::NoIntroducedEvent`] if there is no `introduced` event.
/// - [`Error::FixedAndLastAffected`] if both kinds occur in the range.
pub fn evaluate_semver_events<'a>(
    events: &[Event<'a>],
    version: &Version<'_>,
) -> Result<RangeVerdict<'a>, Error> {
    let mut has_introduced = false;
    let mut has_fixed = false;
    let mut has_last_affected = false;
    let mut has_limit = false;
    let mut below_a_limit = false;
    let mut deciding: Option<(Position<'a>, Event<'a>)> = None;

    for (index, event) in events.iter().enumerate() {
        let bound = Bound::of(event).map_err(|error| Error::EventVersion { index, error })?;
        let order = bound.cmp_version(version);
        let applies = match event {
            Event::Introduced(_) => {
                has_introduced = true;
                order != Ordering::Greater
            }
            Event::Fixed(_) => {
                has_fixed = true;
                order != Ordering::Greater
            }
            Event::LastAffected(_) => {
                has_last_affected = true;
                order == Ordering::Less
            }
            Event::Limit(_) => {
                has_limit = true;
                below_a_limit |= order == Ordering::Greater;
                false
            }
        };
        if !applies {
            continue;
        }
        let position = Position { bound, index };
        let is_latest = match &deciding {
            Some((latest, _)) => position > *latest,
            None => true,
        };
        if is_latest {
            deciding = Some((position, *event));
        }
    }

    if !has_introduced {
        return Err(Error::NoIntroducedEvent);
    }
    if has_fixed && has_last_affected {
        return Err(Error::FixedAndLastAffected);
    }
    if has_limit && !below_a_limit {
        return Ok(RangeVerdict::OutsideLimits);
    }
    let Some((start, Event::Introduced(introduced))) = deciding else {
        return Ok(RangeVerdict::NotAffected);
    };
    Ok(RangeVerdict::Affected(RangeHit {
        introduced,
        upper: next_upper_bound(events, &start)?,
    }))
}

/// Finds the first `fixed` or `last_affected` event positioned after `start`.
fn next_upper_bound<'a>(
    events: &[Event<'a>],
    start: &Position<'a>,
) -> Result<Option<UpperBound<'a>>, Error> {
    let mut next: Option<(Position<'a>, UpperBound<'a>)> = None;
    for (index, event) in events.iter().enumerate() {
        let upper = match *event {
            Event::Fixed(v) => UpperBound::Fixed(v),
            Event::LastAffected(v) => UpperBound::LastAffected(v),
            Event::Introduced(_) | Event::Limit(_) => continue,
        };
        let bound = Bound::of(event).map_err(|error| Error::EventVersion { index, error })?;
        let position = Position { bound, index };
        if position <= *start {
            continue;
        }
        let is_earliest = match &next {
            Some((earliest, _)) => position < *earliest,
            None => true,
        };
        if is_earliest {
            next = Some((position, upper));
        }
    }
    Ok(next.map(|(_, upper)| upper))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::VersionPart;

    fn eval<'a>(events: &[Event<'a>], version: &str) -> Result<RangeVerdict<'a>, Error> {
        match Version::parse(version) {
            Ok(v) => evaluate_semver_events(events, &v),
            Err(e) => panic!("{version:?} should parse: {e}"),
        }
    }

    fn hit<'a>(introduced: &'a str, upper: Option<UpperBound<'a>>) -> RangeVerdict<'a> {
        RangeVerdict::Affected(RangeHit { introduced, upper })
    }

    #[test]
    fn zero_sorts_before_the_lowest_semver_version() {
        // 0.0.0-0 has the lowest precedence of all SemVer versions.
        let events = [Event::Introduced("0")];
        assert_eq!(eval(&events, "0.0.0-0"), Ok(hit("0", None)));
        assert!(Bound::Zero < Bound::At(Version::parse("0.0.0-0").unwrap()));
    }

    #[test]
    fn repeated_introduced_reports_the_latest_one() {
        let events = [
            Event::Introduced("1.0.0"),
            Event::Introduced("2.0.0"),
            Event::Fixed("3.0.0"),
        ];
        let upper = Some(UpperBound::Fixed("3.0.0"));
        assert_eq!(eval(&events, "1.5.0"), Ok(hit("1.0.0", upper)));
        assert_eq!(eval(&events, "2.5.0"), Ok(hit("2.0.0", upper)));
        assert_eq!(eval(&events, "3.0.0"), Ok(RangeVerdict::NotAffected));
    }

    #[test]
    fn introduced_then_fixed_at_the_same_version_is_empty() {
        let events = [Event::Introduced("1.0.0"), Event::Fixed("1.0.0")];
        for version in ["0.9.0", "1.0.0", "1.0.1"] {
            assert_eq!(eval(&events, version), Ok(RangeVerdict::NotAffected), "{version}");
        }
    }

    #[test]
    fn fixed_then_introduced_at_the_same_version_stays_affected() {
        // Two adjacent intervals: [0, 1.0.0) and [1.0.0, 2.0.0).
        let events = [
            Event::Introduced("0"),
            Event::Fixed("1.0.0"),
            Event::Introduced("1.0.0"),
            Event::Fixed("2.0.0"),
        ];
        assert_eq!(eval(&events, "0.9.0"), Ok(hit("0", Some(UpperBound::Fixed("1.0.0")))));
        for version in ["1.0.0", "1.5.0"] {
            assert_eq!(
                eval(&events, version),
                Ok(hit("1.0.0", Some(UpperBound::Fixed("2.0.0")))),
                "{version}"
            );
        }
        assert_eq!(eval(&events, "2.0.0"), Ok(RangeVerdict::NotAffected));
    }

    #[test]
    fn introduced_then_last_affected_at_the_same_version_is_a_single_version() {
        let events = [Event::Introduced("1.2.3"), Event::LastAffected("1.2.3")];
        let upper = Some(UpperBound::LastAffected("1.2.3"));
        assert_eq!(eval(&events, "1.2.2"), Ok(RangeVerdict::NotAffected));
        assert_eq!(eval(&events, "1.2.3"), Ok(hit("1.2.3", upper)));
        assert_eq!(eval(&events, "1.2.4"), Ok(RangeVerdict::NotAffected));
    }

    #[test]
    fn last_affected_then_introduced_at_the_same_version_stays_affected() {
        // Two touching intervals: [0, 1.0.0] and [1.0.0, 2.0.0].
        let events = [
            Event::Introduced("0"),
            Event::LastAffected("1.0.0"),
            Event::Introduced("1.0.0"),
            Event::LastAffected("2.0.0"),
        ];
        let first = Some(UpperBound::LastAffected("1.0.0"));
        let second = Some(UpperBound::LastAffected("2.0.0"));
        assert_eq!(eval(&events, "0.9.0"), Ok(hit("0", first)));
        for version in ["1.0.0", "1.5.0", "2.0.0"] {
            assert_eq!(eval(&events, version), Ok(hit("1.0.0", second)), "{version}");
        }
        assert_eq!(eval(&events, "2.0.1"), Ok(RangeVerdict::NotAffected));
    }

    #[test]
    fn any_satisfied_limit_is_enough() {
        let events = [
            Event::Introduced("0"),
            Event::Limit("1.0.0"),
            Event::Limit("2.0.0"),
        ];
        assert_eq!(eval(&events, "1.5.0"), Ok(hit("0", None)));
        assert_eq!(eval(&events, "2.0.0"), Ok(RangeVerdict::OutsideLimits));
        let infinite = [Event::Introduced("0"), Event::Limit("1.0.0"), Event::Limit("*")];
        assert_eq!(eval(&infinite, "99.0.0"), Ok(hit("0", None)));
    }

    #[test]
    fn special_values_are_only_valid_for_their_own_event_kind() {
        let count = VersionError::CoreComponentCount;
        let expected = Err(Error::EventVersion { index: 1, error: count });
        for bad in [
            Event::Fixed("0"),
            Event::Fixed("*"),
            Event::LastAffected("0"),
            Event::Limit("0"),
        ] {
            let events = [Event::Introduced("0"), bad];
            assert_eq!(eval(&events, "1.0.0"), expected, "{bad:?}");
        }
        assert_eq!(
            eval(&[Event::Introduced("*")], "1.0.0"),
            Err(Error::EventVersion { index: 0, error: count })
        );
    }

    #[test]
    fn malformed_event_is_reported_even_if_it_would_not_decide() {
        let events = [
            Event::Introduced("0"),
            Event::Fixed("1.0.0"),
            Event::Introduced("v9.0.0"),
        ];
        assert_eq!(
            eval(&events, "0.5.0"),
            Err(Error::EventVersion {
                index: 2,
                error: VersionError::InvalidCharacter(VersionPart::Major)
            })
        );
    }

    #[test]
    fn oversized_wildcard_limit_is_rejected() {
        let long = "*".repeat(MAX_VERSION_LEN + 1);
        let events = [Event::Introduced("0"), Event::Limit(&long)];
        assert_eq!(
            eval(&events, "1.0.0"),
            Err(Error::EventVersion {
                index: 1,
                error: VersionError::TooLong
            })
        );
    }

    #[test]
    fn structural_requirements_are_enforced() {
        assert_eq!(eval(&[], "1.0.0"), Err(Error::NoIntroducedEvent));
        assert_eq!(eval(&[Event::Fixed("1.0.0")], "1.0.0"), Err(Error::NoIntroducedEvent));
        let mixed = [
            Event::Introduced("0"),
            Event::Fixed("1.0.0"),
            Event::LastAffected("2.0.0"),
        ];
        assert_eq!(eval(&mixed, "0.1.0"), Err(Error::FixedAndLastAffected));
    }

    #[test]
    fn fixed_hint_only_for_fixed_bounds() {
        let fixed = RangeHit {
            introduced: "0",
            upper: Some(UpperBound::Fixed("1.0.0")),
        };
        let last = RangeHit {
            introduced: "0",
            upper: Some(UpperBound::LastAffected("1.0.0")),
        };
        let open = RangeHit {
            introduced: "0",
            upper: None,
        };
        assert_eq!(fixed.fixed_hint(), Some("1.0.0"));
        assert_eq!(last.fixed_hint(), None);
        assert_eq!(open.fixed_hint(), None);
    }
}
