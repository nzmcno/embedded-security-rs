//! Releases of BlueZ.

/// A release of BlueZ, such as 5.66.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BluezVersion {
    // The order of the fields is the order of comparison.
    major: u8,
    minor: u8,
}

/// The number behind `5.` in the oldest and newest compared release.
pub(crate) const OLDEST: u8 = 22;
pub(crate) const NEWEST: u8 = 88;

impl BluezVersion {
    /// The oldest release whose keys and defaults this crate knows.
    pub const OLDEST_COMPARED: Self = Self::new(5, OLDEST);
    /// The newest release whose keys and defaults this crate knows.
    pub const NEWEST_COMPARED: Self = Self::new(5, NEWEST);

    /// Creates a version. `bluetoothd --version` prints it.
    ///
    /// Leave out what a distribution adds: `5.66-1+deb12u3` is 5.66.
    #[must_use]
    pub const fn new(major: u8, minor: u8) -> Self {
        Self { major, minor }
    }

    pub(crate) fn is_compared(self) -> bool {
        (Self::OLDEST_COMPARED..=Self::NEWEST_COMPARED).contains(&self)
    }

    /// The number behind `5.` of the nearest compared release.
    pub(crate) fn release(self) -> u8 {
        self.clamp(Self::OLDEST_COMPARED, Self::NEWEST_COMPARED).minor
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_release() {
        for (major, minor, release, is_compared) in [
            (0, 0, 22, false),
            (4, 101, 22, false),
            (5, 21, 22, false),
            (5, 22, 22, true),
            (5, 66, 66, true),
            (5, 88, 88, true),
            (5, 89, 88, false),
            (6, 0, 88, false),
            (255, 255, 88, false),
        ] {
            let version = BluezVersion::new(major, minor);
            assert_eq!(version.release(), release, "{version:?}");
            assert_eq!(version.is_compared(), is_compared, "{version:?}");
        }
    }
}
