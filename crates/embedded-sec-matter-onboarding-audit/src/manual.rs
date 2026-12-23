//! Manual pairing code (Matter Core 1.0 §5.1.4.1, Tables 38 to 40).

use crate::passcode::Passcode;
use crate::{verhoeff, Error};

/// Longest accepted manual code text in bytes, separators included.
pub const MAX_MANUAL_TEXT_LEN: usize = 64;

/// Digits of a code without Vendor and Product ID, check digit included.
const SHORT_LEN: usize = 11;
/// Digits of a code with Vendor and Product ID, check digit included.
const LONG_LEN: usize = 21;

/// A decoded manual pairing code.
///
/// The passcode is held but cannot be read, compared or printed. The type has
/// no `PartialEq` or `Hash`, because either would allow guessing it.
#[derive(Debug)]
pub struct ManualCode {
    short_discriminator: u8,
    vendor_id: Option<u16>,
    product_id: Option<u16>,
    pub(crate) passcode: Passcode,
}

impl ManualCode {
    /// The upper four bits of the 12-bit discriminator, 0–15. The manual code
    /// does not contain the lower eight.
    #[must_use]
    pub const fn short_discriminator(&self) -> u8 {
        self.short_discriminator
    }

    /// Vendor ID, present in 21-digit codes only.
    #[must_use]
    pub const fn vendor_id(&self) -> Option<u16> {
        self.vendor_id
    }

    /// Product ID, present in 21-digit codes only.
    #[must_use]
    pub const fn product_id(&self) -> Option<u16> {
        self.product_id
    }

    /// Whether the passcode is in the specification's list of invalid
    /// passcodes (§5.1.7.1).
    #[must_use]
    pub fn passcode_is_disallowed(&self) -> bool {
        self.passcode.is_disallowed()
    }

    /// Whether the passcode is outside 1–99999998 (§5.1.1.6).
    #[must_use]
    pub const fn passcode_is_out_of_range(&self) -> bool {
        self.passcode.is_out_of_range()
    }

    /// Whether the passcode is the Matter SDK's documented test default.
    #[must_use]
    pub const fn passcode_is_sdk_test_default(&self) -> bool {
        self.passcode.is_sdk_test_default()
    }
}

/// Decodes an 11- or 21-digit manual pairing code.
///
/// `-` and spaces between digits are ignored.
///
/// # Errors
///
/// Returns an [`Error`] for any other character, a wrong number of digits, a
/// wrong check digit, an unsupported version, a Vendor/Product ID flag that
/// contradicts the length, and digit groups too large for their fields. The
/// check digit is verified before any field is looked at.
pub fn parse_manual_code(text: &str) -> Result<ManualCode, Error> {
    if text.is_empty() {
        return Err(Error::Empty);
    }
    if text.len() > MAX_MANUAL_TEXT_LEN {
        return Err(Error::TooLong);
    }

    let mut digits = [0u8; LONG_LEN];
    let mut count = 0usize;
    for (position, byte) in text.bytes().enumerate() {
        match byte {
            b'0'..=b'9' => {
                if let Some(slot) = digits.get_mut(count) {
                    *slot = byte - b'0';
                }
                count = count.saturating_add(1);
            }
            b'-' | b' ' => {}
            _ => return Err(Error::InvalidManualChar { position }),
        }
    }

    let is_long = match count {
        SHORT_LEN => false,
        LONG_LEN => true,
        _ => return Err(Error::InvalidManualLength { digits: count }),
    };
    if !verhoeff::is_valid(digits.get(..count).unwrap_or_default()) {
        return Err(Error::CheckDigitMismatch);
    }

    let first = number(&digits, 0, 1);
    if first > 7 {
        return Err(Error::UnsupportedManualVersion);
    }
    if (first & 0b100 != 0) != is_long {
        return Err(Error::VidPidFlagMismatch);
    }

    // Digits 2-6: two discriminator bits above the 14 low passcode bits.
    // Digits 7-10: the 13 high passcode bits.
    let second = number(&digits, 1, 5);
    let third = number(&digits, 6, 4);
    if second > 0xFFFF || third > 0x1FFF {
        return Err(Error::ManualChunkOutOfRange);
    }

    let (vendor_id, product_id) = if is_long {
        (Some(identifier(&digits, 10)?), Some(identifier(&digits, 15)?))
    } else {
        (None, None)
    };

    Ok(ManualCode {
        // Two bits from each group, so at most 15.
        short_discriminator: (((first & 0b11) << 2) | (second >> 14)) as u8,
        vendor_id,
        product_id,
        passcode: Passcode::new((third << 14) | (second & 0x3FFF)),
    })
}

/// Reads `len` digits (at most five) from `start` as a decimal number.
fn number(digits: &[u8; LONG_LEN], start: usize, len: usize) -> u32 {
    digits
        .iter()
        .skip(start)
        .take(len)
        .fold(0, |number, &digit| number * 10 + u32::from(digit))
}

/// Reads a five-digit Vendor or Product ID.
fn identifier(digits: &[u8; LONG_LEN], start: usize) -> Result<u16, Error> {
    u16::try_from(number(digits, start, 5)).map_err(|_| Error::ManualVendorProductOutOfRange)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{manual_code, with_check_digit};

    fn assert_decodes(text: &str, short: u8, passcode: u32, ids: Option<(u16, u16)>) {
        let code = parse_manual_code(text).unwrap();
        assert_eq!(code.short_discriminator(), short);
        assert_eq!(code.passcode.value_for_test(), passcode);
        assert_eq!(code.vendor_id(), ids.map(|(vendor_id, _)| vendor_id));
        assert_eq!(code.product_id(), ids.map(|(_, product_id)| product_id));
    }

    #[test]
    fn known_answers() {
        // connectedhomeip v1.6.1.0, src/setup_payload/python/README.md:11.
        //   3 -> discriminator bits 11; 49701 = 0xC225 -> bits 11, low 549;
        //   1233 << 14 | 549 = 20202021; discriminator 0b1111 = 15
        assert_decodes("34970112332", 15, 20_202_021, None);
        // src/setup_payload/tests/TestManualCode.cpp:73-86.
        //   2 -> bits 10; 41295 = 0xA14F -> bits 10, low 8527;
        //   0753 << 14 | 8527 = 12345679; discriminator 0b1010 = 10
        assert_decodes("24129507533", 10, 12_345_679, None);
        // Same file, line 131: 6 = flag 1 and bits 10, then VID and PID.
        assert_decodes(
            "641295075345367145262",
            10,
            12_345_679,
            Some((45_367, 14_526)),
        );
    }

    #[test]
    fn known_answers_with_check_digit_from_the_helper() {
        // TestManualCode.cpp:227-259; the SDK tests compute the digit as well.
        for (body, short, passcode, ids) in [
            ("63610875354536714526", 0xA, 123_456_780, (45_367, 14_526)),
            ("52927623630456200032", 0x5, 38_728_284, (4_562, 32)),
            ("40000100000000100001", 0x0, 1, (1, 1)),
        ] {
            assert_decodes(&with_check_digit(body), short, passcode, Some(ids));
        }
    }

    #[test]
    fn field_boundaries_round_trip() {
        for discriminator in [0, 0x0FF, 0x100, 0x3FF, 0x400, 0xBFF, 0xC00, 0xFFF] {
            for passcode in [0, 1, 0x3FFF, 0x4000, 99_999_998, 0x7FF_FFFF] {
                for ids in [None, Some((0, 0)), Some((1, 0xFFFF)), Some((0xFFFF, 1))] {
                    assert_decodes(
                        &manual_code(discriminator, passcode, ids),
                        (discriminator >> 8) as u8,
                        passcode,
                        ids,
                    );
                }
            }
        }
    }
}
