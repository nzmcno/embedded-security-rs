//! SemVer 2.0.0 precedence through the public API.

use core::cmp::Ordering;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use embedded_sec_advisory_match::{Version, MAX_VERSION_LEN};
use proptest::prelude::*;

/// Asserts that the versions are strictly increasing, comparing every pair both ways.
fn assert_strictly_increasing(chain: &[&str]) {
    for (i, left) in chain.iter().enumerate() {
        for (j, right) in chain.iter().enumerate() {
            let a = Version::parse(left).unwrap();
            let b = Version::parse(right).unwrap();
            assert_eq!(a.cmp(&b), i.cmp(&j), "{left} vs {right}");
            assert_eq!(a == b, i == j, "{left} vs {right}");
        }
    }
}

#[test]
fn section_11_2_core_numbers() {
    assert_strictly_increasing(&["1.0.0", "2.0.0", "2.1.0", "2.1.1"]);
}

#[test]
fn section_11_3_prerelease_is_lower_than_release() {
    assert_strictly_increasing(&["1.0.0-alpha", "1.0.0"]);
}

#[test]
fn section_11_4_prerelease_chain() {
    assert_strictly_increasing(&[
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
    ]);
}

#[test]
fn section_2_numeric_increase() {
    assert_strictly_increasing(&["1.9.0", "1.10.0", "1.11.0"]);
}

#[test]
fn section_10_build_metadata_does_not_affect_precedence() {
    let plain = Version::parse("1.0.0-beta").unwrap();
    let with_build = Version::parse("1.0.0-beta+exp.sha.5114f85").unwrap();
    assert_eq!(plain, with_build);
    assert_eq!(plain.cmp(&with_build), Ordering::Equal);
    assert_ne!(plain.as_str(), with_build.as_str());
}

/// Independent model of one pre-release identifier. The derived order puts every number
/// before every text identifier (§11.4.3).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ModelIdentifier {
    Number(u64),
    Text(String),
}

/// Independent model of precedence: the derived tuple order. The `bool` is "is a release",
/// and `Vec` compares element by element with a shorter prefix first (§11.4.4).
type ModelKey = (u64, u64, u64, bool, Vec<ModelIdentifier>);

fn identifier() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec![
        "0", "1", "2", "10", "99", "a", "A", "B", "-", "--", "a1", "1a", "0a", "alpha", "beta",
        "rc",
    ])
}

/// Small numbers and few identifiers, so that equal prefixes and equal versions are common.
fn version_with_key() -> impl Strategy<Value = (String, ModelKey)> {
    (
        0u64..3,
        0u64..3,
        0u64..3,
        prop::collection::vec(identifier(), 0..4),
        prop::collection::vec(identifier(), 0..3),
    )
        .prop_map(|(major, minor, patch, pre, build)| {
            let mut text = format!("{major}.{minor}.{patch}");
            if !pre.is_empty() {
                text.push('-');
                text.push_str(&pre.join("."));
            }
            if !build.is_empty() {
                text.push('+');
                text.push_str(&build.join("."));
            }
            let model: Vec<ModelIdentifier> = pre
                .iter()
                .map(|id| match id.parse::<u64>() {
                    Ok(number) => ModelIdentifier::Number(number),
                    Err(_) => ModelIdentifier::Text((*id).to_string()),
                })
                .collect();
            (text, (major, minor, patch, pre.is_empty(), model))
        })
}

fn hash_of(version: &Version<'_>) -> u64 {
    let mut hasher = DefaultHasher::new();
    version.hash(&mut hasher);
    hasher.finish()
}

proptest! {
    #[test]
    fn precedence_agrees_with_the_model(
        (left, left_key) in version_with_key(),
        (right, right_key) in version_with_key(),
    ) {
        let a = Version::parse(&left).unwrap();
        let b = Version::parse(&right).unwrap();
        prop_assert_eq!(a.cmp(&b), left_key.cmp(&right_key), "{} vs {}", left, right);
    }

    #[test]
    fn precedence_is_a_total_order_consistent_with_eq(
        (x, _) in version_with_key(),
        (y, _) in version_with_key(),
        (z, _) in version_with_key(),
    ) {
        let a = Version::parse(&x).unwrap();
        let b = Version::parse(&y).unwrap();
        let c = Version::parse(&z).unwrap();
        // Reflexive, antisymmetric, consistent with `Eq`, `PartialOrd` and `Hash`.
        prop_assert_eq!(a.cmp(&a), Ordering::Equal);
        prop_assert_eq!(a.cmp(&b), b.cmp(&a).reverse());
        prop_assert_eq!(a == b, a.cmp(&b) == Ordering::Equal);
        prop_assert_eq!(a.partial_cmp(&b), Some(a.cmp(&b)));
        if a == b {
            prop_assert_eq!(hash_of(&a), hash_of(&b));
        }
        // Transitive.
        if a <= b && b <= c {
            prop_assert!(a <= c, "{} <= {} <= {}", x, y, z);
        }
    }

    #[test]
    fn valid_versions_round_trip((text, key) in version_with_key()) {
        let version = Version::parse(&text).unwrap();
        prop_assert_eq!(version.to_string(), text.as_str());
        prop_assert_eq!((version.major(), version.minor(), version.patch()), (key.0, key.1, key.2));
        prop_assert_eq!(version.is_prerelease(), !key.3);
    }

    #[test]
    fn parse_never_panics_on_arbitrary_text(text in any::<String>()) {
        let _ = Version::parse(&text);
    }

    #[test]
    fn accepted_versions_satisfy_the_grammar(text in "[0-2]\\.[0-2]\\.[0-2][0-9a-zA-Z.+-]{0,12}") {
        if let Ok(version) = Version::parse(&text) {
            prop_assert!(text.len() <= MAX_VERSION_LEN);
            prop_assert_eq!(version.as_str(), text.as_str());
            // Rebuilding from the parts gives the input, so no part was dropped.
            let mut rebuilt =
                format!("{}.{}.{}", version.major(), version.minor(), version.patch());
            for (separator, part) in [('-', version.pre()), ('+', version.build())] {
                if let Some(part) = part {
                    prop_assert!(part.split('.').all(|id| !id.is_empty()));
                    rebuilt.push(separator);
                    rebuilt.push_str(part);
                }
            }
            prop_assert_eq!(rebuilt.as_str(), text.as_str());
        }
    }
}
