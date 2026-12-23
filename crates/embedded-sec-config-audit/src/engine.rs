use subtle::{Choice, ConstantTimeEq};

use crate::value::lookup;
use crate::{
    Check, ConfigEntry, ConfigValue, Finding, FindingKind, FindingSink, OnMissing, Rule,
    SecretPolicy,
};

/// Evaluation counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Summary {
    /// Rules evaluated.
    pub rules_evaluated: usize,
    /// Rules that passed.
    pub passed: usize,
    /// Rules that produced a finding.
    pub violations: usize,
    /// Rules skipped because the key was absent and `OnMissing::Ignore`.
    pub not_applicable: usize,
}

enum Outcome {
    Pass,
    NotApplicable,
    Violation(FindingKind),
}

/// Evaluates every rule against `config` and records one finding per violated
/// rule in `sink`.
///
/// Key lookup uses the **last** matching entry. Work is
/// O(`rules.len()` × `config.len()`); no allocation, no recursion. Findings
/// borrow only rule data.
pub fn evaluate<'r, S>(config: &[ConfigEntry<'_>], rules: &[Rule<'r>], sink: &mut S) -> Summary
where
    S: FindingSink<'r> + ?Sized,
{
    let mut summary = Summary::default();
    for rule in rules {
        summary.rules_evaluated += 1;
        let entry = lookup(config, rule.key());
        match check_rule(rule, entry) {
            Outcome::Pass => summary.passed += 1,
            Outcome::NotApplicable => summary.not_applicable += 1,
            Outcome::Violation(kind) => {
                summary.violations += 1;
                sink.record(Finding::new(rule.id(), rule.severity(), rule.key(), kind));
            }
        }
    }
    summary
}

fn check_rule(rule: &Rule<'_>, entry: Option<&ConfigEntry<'_>>) -> Outcome {
    let check = rule.check();
    let value = match (check, entry) {
        (Check::Required, Some(_)) | (Check::Forbidden, None) => return Outcome::Pass,
        (Check::Required, None) => return Outcome::Violation(FindingKind::Missing),
        (Check::Forbidden, Some(_)) => return Outcome::Violation(FindingKind::ForbiddenPresent),
        (_, None) => {
            return match rule.missing_behavior() {
                OnMissing::Ignore => Outcome::NotApplicable,
                OnMissing::Violation => Outcome::Violation(FindingKind::Missing),
            }
        }
        (_, Some(e)) => e.value(),
    };
    let result = match check {
        Check::Required | Check::Forbidden => Ok(()),
        Check::Equals(expected) => match values_equal(value, expected) {
            Some(true) => Ok(()),
            Some(false) => Err(FindingKind::NotEqual),
            None => Err(FindingKind::TypeMismatch),
        },
        Check::NotEquals(forbidden) => match values_equal(value, forbidden) {
            Some(true) => Err(FindingKind::EqualToForbidden),
            Some(false) => Ok(()),
            None => Err(FindingKind::TypeMismatch),
        },
        Check::IntRange { min, max } => match value.as_i128() {
            Some(v) if v >= i128::from(min) && v <= i128::from(max) => Ok(()),
            Some(_) => Err(FindingKind::OutOfRange),
            None => Err(FindingKind::TypeMismatch),
        },
        Check::OneOf(set) => match value.as_bytes() {
            Some(v) if set.iter().any(|candidate| *candidate == v) => Ok(()),
            Some(_) => Err(FindingKind::NotInSet),
            None => Err(FindingKind::TypeMismatch),
        },
        Check::MinLength(n) => match value.as_bytes() {
            Some(v) if v.len() >= n => Ok(()),
            Some(_) => Err(FindingKind::TooShort),
            None => Err(FindingKind::TypeMismatch),
        },
        Check::MaxLength(n) => match value.as_bytes() {
            Some(v) if v.len() <= n => Ok(()),
            Some(_) => Err(FindingKind::TooLong),
            None => Err(FindingKind::TypeMismatch),
        },
        Check::Prefix(prefix) => match value.as_bytes() {
            Some(v) if v.starts_with(prefix) => Ok(()),
            Some(_) => Err(FindingKind::PrefixMismatch),
            None => Err(FindingKind::TypeMismatch),
        },
        Check::BoolMust(expected) => match value {
            ConfigValue::Bool(b) if b == expected => Ok(()),
            ConfigValue::Bool(_) => Err(FindingKind::BoolMismatch),
            _ => Err(FindingKind::TypeMismatch),
        },
        Check::Secret(policy) => check_secret(value, &policy),
    };
    match result {
        Ok(()) => Outcome::Pass,
        Err(kind) => Outcome::Violation(kind),
    }
}

/// `Some(equal)` for comparable types, `None` for a type mismatch.
fn values_equal(a: ConfigValue<'_>, b: ConfigValue<'_>) -> Option<bool> {
    if let (ConfigValue::Bool(x), ConfigValue::Bool(y)) = (a, b) {
        return Some(x == y);
    }
    if let (Some(x), Some(y)) = (a.as_i128(), b.as_i128()) {
        return Some(x == y);
    }
    if let (Some(x), Some(y)) = (a.as_bytes(), b.as_bytes()) {
        return Some(x == y);
    }
    if let (ConfigValue::Unquoted(x), ConfigValue::Unquoted(y)) = (a, b) {
        return Some(x == y);
    }
    None
}

/// Secret checks in order: type, empty, known default, minimum length.
fn check_secret(value: ConfigValue<'_>, policy: &SecretPolicy<'_>) -> Result<(), FindingKind> {
    let Some(secret) = value.as_bytes() else {
        return Err(FindingKind::TypeMismatch);
    };
    if secret.is_empty() {
        return Err(FindingKind::SecretEmpty);
    }
    if matches_known_default(secret, policy.known_defaults) {
        return Err(FindingKind::SecretKnownDefault);
    }
    if secret.len() < policy.min_len {
        return Err(FindingKind::SecretTooShort);
    }
    Ok(())
}

/// Compares `secret` with **every** default using `subtle::ConstantTimeEq`
/// and accumulates the result without early exit. Per subtle's documentation,
/// `[T]::ct_eq` returns early when lengths differ, so the secret's length is
/// not hidden; its content is.
fn matches_known_default(secret: &[u8], defaults: &[&[u8]]) -> bool {
    let mut hit = Choice::from(0u8);
    for &candidate in defaults {
        hit |= secret.ct_eq(candidate);
    }
    bool::from(hit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FindingBuffer, Severity};

    fn entry<'a>(key: &'a [u8], value: ConfigValue<'a>) -> ConfigEntry<'a> {
        ConfigEntry::new(key, value).unwrap()
    }

    fn run(check: Check<'static>, value: Option<ConfigValue<'static>>) -> Option<FindingKind> {
        let rules = [Rule::new("R", Severity::High, b"K", check, "")];
        let cfg_storage;
        let cfg: &[ConfigEntry<'static>] = match value {
            Some(v) => {
                cfg_storage = [entry(b"K", v)];
                &cfg_storage
            }
            None => &[],
        };
        let mut sink: FindingBuffer<'static, 4> = FindingBuffer::new();
        let summary = evaluate(cfg, &rules, &mut sink);
        assert_eq!(summary.rules_evaluated, 1);
        sink.as_slice().first().map(|f| f.kind)
    }

    #[test]
    fn required_and_forbidden() {
        assert_eq!(run(Check::Required, None), Some(FindingKind::Missing));
        assert_eq!(run(Check::Required, Some(ConfigValue::Bool(false))), None);
        assert_eq!(run(Check::Forbidden, None), None);
        assert_eq!(
            run(Check::Forbidden, Some(ConfigValue::Int(0))),
            Some(FindingKind::ForbiddenPresent)
        );
    }

    #[test]
    fn equals_and_not_equals() {
        let eq = Check::Equals(ConfigValue::Int(3));
        assert_eq!(run(eq, Some(ConfigValue::UInt(3))), None);
        assert_eq!(run(eq, Some(ConfigValue::Int(4))), Some(FindingKind::NotEqual));
        assert_eq!(run(eq, Some(ConfigValue::Str(b"3"))), Some(FindingKind::TypeMismatch));
        let ne = Check::NotEquals(ConfigValue::Str(b"debug"));
        assert_eq!(run(ne, Some(ConfigValue::Bytes(b"debug"))), Some(FindingKind::EqualToForbidden));
        assert_eq!(run(ne, Some(ConfigValue::Str(b"release"))), None);
        assert_eq!(run(ne, Some(ConfigValue::Bool(true))), Some(FindingKind::TypeMismatch));
        let b = Check::Equals(ConfigValue::Bool(true));
        assert_eq!(run(b, Some(ConfigValue::Bool(true))), None);
    }

    #[test]
    fn int_range_boundaries() {
        let r = Check::IntRange { min: 0, max: 2 };
        assert_eq!(run(r, Some(ConfigValue::Int(0))), None);
        assert_eq!(run(r, Some(ConfigValue::Int(2))), None);
        assert_eq!(run(r, Some(ConfigValue::Int(-1))), Some(FindingKind::OutOfRange));
        assert_eq!(run(r, Some(ConfigValue::Int(3))), Some(FindingKind::OutOfRange));
        assert_eq!(run(r, Some(ConfigValue::UInt(u64::MAX))), Some(FindingKind::OutOfRange));
        assert_eq!(run(r, Some(ConfigValue::Bool(true))), Some(FindingKind::TypeMismatch));
        let full = Check::IntRange { min: i64::MIN, max: i64::MAX };
        assert_eq!(run(full, Some(ConfigValue::Int(i64::MIN))), None);
        assert_eq!(run(full, Some(ConfigValue::UInt(u64::MAX))), Some(FindingKind::OutOfRange));
    }

    #[test]
    fn byte_checks() {
        static SET: &[&[u8]] = &[b"a", b"bb"];
        assert_eq!(run(Check::OneOf(SET), Some(ConfigValue::Str(b"bb"))), None);
        assert_eq!(run(Check::OneOf(SET), Some(ConfigValue::Str(b"b"))), Some(FindingKind::NotInSet));
        assert_eq!(run(Check::MinLength(2), Some(ConfigValue::Str(b"ab"))), None);
        assert_eq!(run(Check::MinLength(2), Some(ConfigValue::Str(b"a"))), Some(FindingKind::TooShort));
        assert_eq!(run(Check::MaxLength(2), Some(ConfigValue::Str(b"ab"))), None);
        assert_eq!(run(Check::MaxLength(2), Some(ConfigValue::Str(b"abc"))), Some(FindingKind::TooLong));
        assert_eq!(run(Check::Prefix(b"https://"), Some(ConfigValue::Str(b"https://x"))), None);
        assert_eq!(
            run(Check::Prefix(b"https://"), Some(ConfigValue::Str(b"http://x"))),
            Some(FindingKind::PrefixMismatch)
        );
        assert_eq!(run(Check::MinLength(1), Some(ConfigValue::Int(5))), Some(FindingKind::TypeMismatch));
    }

    #[test]
    fn bool_must() {
        assert_eq!(run(Check::BoolMust(true), Some(ConfigValue::Bool(true))), None);
        assert_eq!(
            run(Check::BoolMust(true), Some(ConfigValue::Bool(false))),
            Some(FindingKind::BoolMismatch)
        );
        assert_eq!(
            run(Check::BoolMust(true), Some(ConfigValue::Str(b"y"))),
            Some(FindingKind::TypeMismatch)
        );
        assert_eq!(run(Check::BoolMust(true), None), Some(FindingKind::Missing));
    }

    #[test]
    fn secret_checks() {
        static DEFAULTS: &[&[u8]] = &[b"changeme", b"admin"];
        let p = Check::Secret(SecretPolicy::new(10, DEFAULTS));
        assert_eq!(run(p, Some(ConfigValue::Str(b""))), Some(FindingKind::SecretEmpty));
        assert_eq!(run(p, Some(ConfigValue::Str(b"admin"))), Some(FindingKind::SecretKnownDefault));
        assert_eq!(
            run(p, Some(ConfigValue::Bytes(b"changeme"))),
            Some(FindingKind::SecretKnownDefault)
        );
        // Same prefix, different length: not a default, but too short.
        assert_eq!(run(p, Some(ConfigValue::Str(b"admin1"))), Some(FindingKind::SecretTooShort));
        assert_eq!(run(p, Some(ConfigValue::Str(b"correct-horse-battery"))), None);
        assert_eq!(run(p, Some(ConfigValue::Int(1234))), Some(FindingKind::TypeMismatch));
        // Exactly min_len passes.
        assert_eq!(run(p, Some(ConfigValue::Str(b"0123456789"))), None);
    }

    #[test]
    fn unquoted_text_is_not_a_string() {
        static SET: &[&[u8]] = &[b"abcdefgh"];
        let v = Some(ConfigValue::Unquoted(b"abcdefgh"));
        for check in [
            Check::Secret(SecretPolicy::new(4, &[])),
            Check::MinLength(1),
            Check::MaxLength(100),
            Check::Prefix(b"abc"),
            Check::OneOf(SET),
            Check::Equals(ConfigValue::Str(b"abcdefgh")),
            Check::NotEquals(ConfigValue::Str(b"x")),
            Check::IntRange { min: 0, max: 9 },
        ] {
            assert_eq!(run(check, v), Some(FindingKind::TypeMismatch));
        }
        // A rule can still name an unquoted value, for example a float.
        let eq = Check::Equals(ConfigValue::Unquoted(b"1.5"));
        assert_eq!(run(eq, Some(ConfigValue::Unquoted(b"1.5"))), None);
        assert_eq!(run(eq, Some(ConfigValue::Unquoted(b"2.5"))), Some(FindingKind::NotEqual));
    }

    #[test]
    fn missing_ignore_and_summary() {
        let rules = [
            Rule::new("A", Severity::Low, b"A", Check::BoolMust(true), "")
                .on_missing(OnMissing::Ignore),
            Rule::new("B", Severity::Low, b"B", Check::BoolMust(true), ""),
            Rule::new("C", Severity::Low, b"C", Check::BoolMust(true), ""),
        ];
        let cfg = [entry(b"C", ConfigValue::Bool(false)), entry(b"C", ConfigValue::Bool(true))];
        let mut sink: FindingBuffer<'_, 1> = FindingBuffer::new();
        let s = evaluate(&cfg, &rules, &mut sink);
        assert_eq!((s.rules_evaluated, s.passed, s.violations, s.not_applicable), (3, 1, 1, 1));
        assert_eq!(sink.as_slice()[0].rule_id, "B");
        assert_eq!(sink.as_slice()[0].kind, FindingKind::Missing);
    }

    #[test]
    fn known_default_helper() {
        assert!(matches_known_default(b"x", &[b"y", b"x"]));
        assert!(!matches_known_default(b"x", &[]));
        assert!(!matches_known_default(b"x", &[b"xx"]));
    }
}
