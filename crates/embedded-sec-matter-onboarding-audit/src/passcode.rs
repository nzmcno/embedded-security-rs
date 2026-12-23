use core::fmt;

/// Largest passcode allowed by Matter Core 1.0 §5.1.1.6.
const MAX_VALUE: u32 = 99_999_998;

/// Passcodes ruled out by Matter Core 1.0 §5.1.7.1.
const DISALLOWED: [u32; 12] = [
    0, 11_111_111, 22_222_222, 33_333_333, 44_444_444, 55_555_555, 66_666_666, 77_777_777,
    88_888_888, 99_999_999, 12_345_678, 87_654_321,
];

/// Default test passcode of the Matter SDK
/// (connectedhomeip v1.6.1.0, `src/include/platform/CHIPDeviceConfig.h:1328`).
const SDK_TEST_DEFAULT: u32 = 20_202_021;

/// The 27-bit passcode, which can be tested but not read.
///
/// Deliberately has no `PartialEq` or `Hash`: with fewer than 10^8 values, any
/// comparison against a chosen value can be looped to recover the secret.
pub(crate) struct Passcode(u32);

impl Passcode {
    pub(crate) const fn new(value: u32) -> Self {
        Self(value)
    }

    /// Whether the value is in the specification's invalid list.
    pub(crate) fn is_disallowed(&self) -> bool {
        DISALLOWED.contains(&self.0)
    }

    /// Whether the value is outside 1..=99999998.
    pub(crate) const fn is_out_of_range(&self) -> bool {
        self.0 == 0 || self.0 > MAX_VALUE
    }

    /// Whether the value is the SDK's documented default.
    pub(crate) const fn is_sdk_test_default(&self) -> bool {
        self.0 == SDK_TEST_DEFAULT
    }

    /// Lets unit tests check the decoder. Absent from every other build.
    #[cfg(test)]
    pub(crate) const fn value_for_test(&self) -> u32 {
        self.0
    }
}

impl fmt::Debug for Passcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn every_listed_passcode_is_disallowed() {
        for value in DISALLOWED {
            assert!(Passcode::new(value).is_disallowed());
        }
    }

    #[test]
    fn neighbours_of_listed_passcodes_are_allowed() {
        for value in [1, 11_111_110, 11_111_112, 12_345_677, 12_345_679, 87_654_320] {
            assert!(!Passcode::new(value).is_disallowed());
        }
    }

    #[test]
    fn range_limits() {
        assert!(Passcode::new(0).is_out_of_range());
        assert!(!Passcode::new(1).is_out_of_range());
        assert!(!Passcode::new(99_999_998).is_out_of_range());
        assert!(Passcode::new(99_999_999).is_out_of_range());
        // Largest value of the 27-bit field.
        assert!(Passcode::new((1 << 27) - 1).is_out_of_range());
    }

    #[test]
    fn sdk_default_is_recognised_and_is_not_on_the_disallowed_list() {
        let passcode = Passcode::new(20_202_021);
        assert!(passcode.is_sdk_test_default());
        assert!(!passcode.is_disallowed());
        assert!(!passcode.is_out_of_range());
        assert!(!Passcode::new(20_202_020).is_sdk_test_default());
    }

    #[test]
    fn debug_is_redacted() {
        assert_eq!(format!("{:?}", Passcode::new(58_374_261)), "<redacted>");
        assert_eq!(format!("{:#?}", Passcode::new(58_374_261)), "<redacted>");
    }
}
