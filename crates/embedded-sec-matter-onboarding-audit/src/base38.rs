//! Base-38 decoding (Matter Core 1.0 §5.1.3.1, Table 37 and "Method").
//!
//! Private on purpose: the decoded bytes contain the passcode.

use crate::Error;

const RADIX: u32 = 38;
/// Characters that encode three bytes.
const FULL_GROUP: usize = 5;

/// Returns the value of a Base-38 character.
const fn char_value(character: u8) -> Option<u8> {
    match character {
        b'0'..=b'9' => Some(character - b'0'),
        b'A'..=b'Z' => Some(character - b'A' + 10),
        b'-' => Some(36),
        b'.' => Some(37),
        _ => None,
    }
}

/// Decodes `text` and hands the bytes to `sink` in order.
///
/// `offset` is the position of `text` in the caller's input and is added to the
/// positions in errors. On error, `sink` may already have received the bytes of
/// earlier groups.
pub(crate) fn decode(
    text: &[u8],
    offset: usize,
    mut sink: impl FnMut(u8),
) -> Result<(), Error> {
    let mut position = offset;
    for group in text.chunks(FULL_GROUP) {
        // The least significant character comes first. At most five characters
        // are summed, so the total stays below 38^5 = 79,235,168.
        let mut value = 0u32;
        let mut weight = 1u32;
        for (index, &character) in group.iter().enumerate() {
            let digit = char_value(character).ok_or(Error::InvalidBase38Char {
                position: position.saturating_add(index),
            })?;
            value += u32::from(digit) * weight;
            weight *= RADIX;
        }

        let byte_count: usize = match group.len() {
            5 => 3,
            4 => 2,
            2 => 1,
            _ => return Err(Error::InvalidBase38Length { position }),
        };
        if value >> (8 * byte_count) != 0 {
            return Err(Error::Base38ChunkOverflow { position });
        }
        for byte in value.to_le_bytes().into_iter().take(byte_count) {
            sink(byte);
        }
        position = position.saturating_add(group.len());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::base38_encode;
    use std::vec::Vec;

    fn decoded(text: &str) -> Result<Vec<u8>, Error> {
        let mut bytes = Vec::new();
        decode(text.as_bytes(), 0, |byte| bytes.push(byte))?;
        Ok(bytes)
    }

    #[test]
    fn known_answers() {
        // Vectors: connectedhomeip v1.6.1.0, src/setup_payload/tests/
        // TestQRCode.cpp:165-171 and 236-254. Two checked by hand:
        //   "OT10": O=24, T=29, 1, 0 -> 24 + 29*38 + 1*1444 = 2570 = 0x0A0A.
        //   "-N.B0": 36 + 23*38 + 37*1444 + 11*54872 = 657930 = 0x0A0A0A.
        assert_eq!(decoded("A0"), Ok(Vec::from([10])));
        assert_eq!(decoded("OT10"), Ok(Vec::from([10, 10])));
        assert_eq!(decoded("-N.B0"), Ok(Vec::from([10, 10, 10])));
        assert_eq!(
            decoded("KKHF3W2S013OPM3EJX11"),
            Ok(Vec::from(*b"Hello World!"))
        );
    }

    #[test]
    fn empty_text_decodes_to_nothing() {
        assert_eq!(decoded(""), Ok(Vec::new()));
    }

    #[test]
    fn largest_group_values_and_one_more() {
        // R6 = 27 + 6*38 = 255; NE71 = 23 + 14*38 + 7*1444 + 54872 = 65535;
        // PLS18 = 25 + 21*38 + 28*1444 + 54872 + 8*2085136 = 16777215.
        // The second text of each pair is one larger (TestQRCode.cpp:300-312).
        assert_eq!(decoded("R6"), Ok(Vec::from([0xFF])));
        assert_eq!(decoded("NE71"), Ok(Vec::from([0xFF, 0xFF])));
        assert_eq!(decoded("PLS18"), Ok(Vec::from([0xFF, 0xFF, 0xFF])));
        for text in ["S6", "OE71", "QLS18", "..", "....", "....."] {
            assert_eq!(
                decoded(text),
                Err(Error::Base38ChunkOverflow { position: 0 }),
                "{text}"
            );
        }
    }

    #[test]
    fn every_byte_value_round_trips_at_every_group_size() {
        for byte in 0..=u8::MAX {
            for bytes in [&[byte][..], &[byte, !byte], &[byte, 0x5A, !byte]] {
                assert_eq!(decoded(&base38_encode(bytes)), Ok(bytes.to_vec()));
            }
        }
    }

    #[test]
    fn alphabet_has_exactly_38_characters() {
        let alphabet = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-.";
        assert_eq!(alphabet.len(), 38);
        for byte in 0..=u8::MAX {
            let expected = alphabet.iter().position(|&c| c == byte);
            assert_eq!(char_value(byte).map(usize::from), expected);
        }
    }

    #[test]
    fn invalid_characters_report_their_offset() {
        let mut ignored = |_byte: u8| {};
        assert_eq!(
            decode(b"00000a0", 3, &mut ignored),
            Err(Error::InvalidBase38Char { position: 8 })
        );
        assert_eq!(
            decode(b"0 ", 3, &mut ignored),
            Err(Error::InvalidBase38Char { position: 4 })
        );
    }

    #[test]
    fn group_lengths_one_and_three_are_invalid() {
        for (text, position) in [("0", 0), ("000", 0), ("000000", 5), ("00000000", 5)] {
            assert_eq!(decoded(text), Err(Error::InvalidBase38Length { position }));
        }
    }
}
