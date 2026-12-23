//! A condition of a rule that may be inverted with `!`.

/// A value that a packet has to match, or must not match if `negated`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Condition<T> {
    pub(crate) negated: bool,
    pub(crate) value: T,
}

/// `None` stands for "any".
pub(crate) type Limit<T> = Option<Condition<T>>;

/// `true` if the limit lets a packet pass for which `test` tells whether it
/// matches the value.
pub(crate) fn meets<T>(limit: &Limit<T>, test: impl FnOnce(&T) -> bool) -> bool {
    match limit {
        None => true,
        Some(condition) => test(&condition.value) != condition.negated,
    }
}

/// `true` if every packet that meets `narrow` certainly meets `wide`. May answer
/// `false` for limits that do cover each other in a way it does not recognise.
pub(crate) fn covers<T>(
    wide: &Limit<T>,
    narrow: &Limit<T>,
    contains: impl Fn(&T, &T) -> bool,
    disjoint: impl Fn(&T, &T) -> bool,
) -> bool {
    let Some(wide) = wide else { return true };
    let Some(narrow) = narrow else { return false };
    match (wide.negated, narrow.negated) {
        (false, false) => contains(&wide.value, &narrow.value),
        (true, true) => contains(&narrow.value, &wide.value),
        (true, false) => disjoint(&wide.value, &narrow.value),
        (false, true) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limit(negated: bool, value: u8) -> Limit<u8> {
        Some(Condition { negated, value })
    }

    #[test]
    fn meets_with_and_without_negation() {
        assert!(meets(&None::<Condition<u8>>, |_| false));
        assert!(meets(&limit(false, 1), |value| *value == 1));
        assert!(!meets(&limit(true, 1), |value| *value == 1));
        assert!(meets(&limit(true, 1), |value| *value == 2));
    }

    #[test]
    fn covers_agrees_with_a_search_over_all_values() {
        let limits = [
            None,
            limit(false, 1),
            limit(false, 2),
            limit(true, 1),
            limit(true, 2),
        ];
        for wide in &limits {
            for narrow in &limits {
                let expected = (0..=u8::MAX).all(|packet| {
                    !meets(narrow, |value| *value == packet)
                        || meets(wide, |value| *value == packet)
                });
                let found = covers(wide, narrow, |a, b| a == b, |a, b| a != b);
                assert_eq!(found, expected);
            }
        }
    }
}
