//! Set relations between match sets (Al-Shaer et al., IEEE JSAC 2005, section III-A,
//! generalised to partially overlapping intervals).

/// Relation of a match set `A` (the receiver) to a match set `B` (the argument).
///
/// Every match set compared by this crate is non-empty (a CIDR contains at least one
/// address and [`crate::PortRange`] cannot be inverted), so the five cases are
/// exhaustive and mutually exclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Relation {
    /// `A ∩ B = ∅` ("completely" or "partially disjoint" in the paper).
    Disjoint,
    /// `A = B` ("exactly matching").
    Equal,
    /// `A ⊂ B`, strictly ("subset match" of an inclusive match).
    Subset,
    /// `A ⊃ B`, strictly ("superset match" of an inclusive match).
    Superset,
    /// `A ∩ B ≠ ∅`, and neither contains the other ("correlated", or partially
    /// overlapping intervals).
    Overlap,
}

impl Relation {
    /// The relation seen from the other side (`Subset` ↔ `Superset`).
    #[must_use]
    pub const fn reverse(self) -> Self {
        match self {
            Self::Subset => Self::Superset,
            Self::Superset => Self::Subset,
            other => other,
        }
    }

    /// `true` if `A ⊆ B` (`Equal` or `Subset`).
    #[must_use]
    pub const fn is_within(self) -> bool {
        matches!(self, Self::Equal | Self::Subset)
    }

    /// `true` if `A ∩ B ≠ ∅`.
    #[must_use]
    pub const fn intersects(self) -> bool {
        !matches!(self, Self::Disjoint)
    }
}

/// Combines per-dimension relations of a product set `A1×…×An` vs `B1×…×Bn`
/// (all factors non-empty):
///
/// - any dimension disjoint → `Disjoint`;
/// - all equal → `Equal`;
/// - all `⊆` with at least one strict → `Subset` (and symmetrically `Superset`);
/// - otherwise → `Overlap`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ProductRelation {
    disjoint: bool,
    subset: bool,
    superset: bool,
    overlap: bool,
}

impl ProductRelation {
    pub(crate) const fn new() -> Self {
        Self {
            disjoint: false,
            subset: false,
            superset: false,
            overlap: false,
        }
    }

    pub(crate) fn add(&mut self, r: Relation) {
        match r {
            Relation::Disjoint => self.disjoint = true,
            Relation::Equal => {}
            Relation::Subset => self.subset = true,
            Relation::Superset => self.superset = true,
            Relation::Overlap => self.overlap = true,
        }
    }

    pub(crate) const fn finish(self) -> Relation {
        if self.disjoint {
            Relation::Disjoint
        } else if self.overlap || (self.subset && self.superset) {
            Relation::Overlap
        } else if self.subset {
            Relation::Subset
        } else if self.superset {
            Relation::Superset
        } else {
            Relation::Equal
        }
    }
}

/// Relation between two optional singleton constraints, where `None` means "any
/// value of the dimension" (the full set) and `Some(v)` the singleton `{v}`.
pub(crate) fn optional_relation<T: PartialEq>(a: Option<T>, b: Option<T>) -> Relation {
    match (a, b) {
        (None, None) => Relation::Equal,
        (None, Some(_)) => Relation::Superset,
        (Some(_), None) => Relation::Subset,
        (Some(x), Some(y)) => {
            if x == y {
                Relation::Equal
            } else {
                Relation::Disjoint
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn combine(rs: &[Relation]) -> Relation {
        let mut p = ProductRelation::new();
        for &r in rs {
            p.add(r);
        }
        p.finish()
    }

    #[test]
    fn product_rules() {
        use Relation::*;
        assert_eq!(combine(&[]), Equal);
        assert_eq!(combine(&[Equal, Equal]), Equal);
        assert_eq!(combine(&[Equal, Subset]), Subset);
        assert_eq!(combine(&[Superset, Equal]), Superset);
        assert_eq!(combine(&[Subset, Superset]), Overlap);
        assert_eq!(combine(&[Overlap, Equal]), Overlap);
        assert_eq!(combine(&[Subset, Overlap]), Overlap);
        assert_eq!(combine(&[Subset, Disjoint]), Disjoint);
        assert_eq!(combine(&[Overlap, Disjoint, Superset]), Disjoint);
    }

    #[test]
    fn optional_singletons() {
        assert_eq!(optional_relation::<u8>(None, None), Relation::Equal);
        assert_eq!(optional_relation(None, Some(1u8)), Relation::Superset);
        assert_eq!(optional_relation(Some(1u8), None), Relation::Subset);
        assert_eq!(optional_relation(Some(1u8), Some(1)), Relation::Equal);
        assert_eq!(optional_relation(Some(1u8), Some(2)), Relation::Disjoint);
    }

    #[test]
    fn reverse_and_predicates() {
        assert_eq!(Relation::Subset.reverse(), Relation::Superset);
        assert_eq!(Relation::Superset.reverse(), Relation::Subset);
        assert_eq!(Relation::Overlap.reverse(), Relation::Overlap);
        assert!(Relation::Equal.is_within());
        assert!(Relation::Subset.is_within());
        assert!(!Relation::Superset.is_within());
        assert!(!Relation::Disjoint.intersects());
        assert!(Relation::Overlap.intersects());
    }
}
