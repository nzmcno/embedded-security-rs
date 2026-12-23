//! Versions of RAUC.

/// A version of RAUC, such as 1.15.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RaucVersion {
    // The order of the fields is the order of comparison.
    major: u8,
    minor: u8,
    patch: u8,
}

impl RaucVersion {
    /// The oldest version whose keys and defaults this crate knows.
    pub const OLDEST_COMPARED: Self = Self::new(1, 0, 0);
    /// The newest version whose keys and defaults this crate knows.
    pub const NEWEST_COMPARED: Self = Self::new(1, 15, 2);

    /// Creates a version. `rauc --version` prints it.
    #[must_use]
    pub const fn new(major: u8, minor: u8, patch: u8) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

/// `true` if the stated version is older. An unknown version gives `false`.
pub(crate) fn is_older(version: Option<RaucVersion>, minor: u8) -> bool {
    version.is_some_and(|version| version < RaucVersion::new(1, minor, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order() {
        assert!(RaucVersion::new(1, 9, 9) < RaucVersion::new(1, 10, 0));
        assert!(RaucVersion::new(1, 15, 1) < RaucVersion::NEWEST_COMPARED);
        assert!(RaucVersion::new(0, 4, 0) < RaucVersion::OLDEST_COMPARED);
    }

    #[test]
    fn older() {
        assert!(!is_older(None, 5));
        assert!(is_older(Some(RaucVersion::new(1, 4, 9)), 5));
        assert!(!is_older(Some(RaucVersion::new(1, 5, 0)), 5));
    }
}
