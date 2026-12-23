//! Verhoeff check digit, as required for the manual pairing code by Matter
//! Core 1.0 §5.1.4.1 ("Check Digit"). The tables are the published ones. The
//! tests derive the multiplication table from the group law, and the other
//! permutation rows from row 1, which is a constant of the algorithm.
//!
//! Private on purpose: computing the check digit of a partial code would tell
//! something about the missing digits.

/// Multiplication in the dihedral group D5.
const MULTIPLY: [[u8; 10]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

/// Row `i` is the digit permutation applied `i` times; it repeats after eight.
const PERMUTE: [[u8; 10]; 8] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

/// Checks digits (values 0–9, not ASCII) whose last one is the check digit.
///
/// Returns `false` for an empty slice and for values above 9.
pub(crate) fn is_valid(digits: &[u8]) -> bool {
    !digits.is_empty() && product(digits) == Some(0)
}

/// Multiplies the permuted digits, starting with the rightmost.
fn product(digits: &[u8]) -> Option<u8> {
    let mut result = 0u8;
    for (row, &digit) in PERMUTE.iter().cycle().zip(digits.iter().rev()) {
        let permuted = *row.get(usize::from(digit))?;
        result = *MULTIPLY
            .get(usize::from(result))?
            .get(usize::from(permuted))?;
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{dihedral, with_check_digit};
    use std::vec::Vec;

    fn digits(text: &str) -> Vec<u8> {
        text.bytes().map(|byte| byte - b'0').collect()
    }

    // How to read the walks: the check digit is position 0. Going left from it,
    // the digit at position i is permuted by row i mod 8 ("p") and multiplied
    // into the running product ("c"). The check digit is the inverse of the
    // final c: (5 - c) mod 5 for c below 5, otherwise c itself.

    #[test]
    fn known_answer_236() {
        // The common textbook example, 236 -> check digit 3.
        //   i  digit  p  c
        //   1    6    3  3
        //   2    3    3  1
        //   3    2    1  2   -> inverse 3
        assert!(is_valid(&digits("2363")));
    }

    #[test]
    fn known_answer_short_code() {
        // 34970112332 (connectedhomeip v1.6.1.0,
        // src/setup_payload/python/README.md:11).
        //   i  digit  p  c
        //   1    3    6  6
        //   2    3    3  8
        //   3    2    1  7
        //   4    1    4  8
        //   5    1    2  6
        //   6    0    2  9
        //   7    7    2  7
        //   8    9    9  3
        //   9    4    2  0
        //  10    3    3  3   -> inverse 2
        assert!(is_valid(&digits("34970112332")));
    }

    #[test]
    fn known_answer_second_short_code() {
        // 2412950753 (TestManualCode.cpp:86; the check digit is computed here).
        //   i  digit  p  c
        //   1    3    6  6
        //   2    5    9  2
        //   3    7    5  7
        //   4    0    9  3
        //   5    5    7  5
        //   6    9    5  0
        //   7    2    4  4
        //   8    1    1  0
        //   9    4    2  2
        //  10    2    0  2   -> inverse 3
        assert!(is_valid(&digits("24129507533")));
    }

    #[test]
    fn known_answer_long_code() {
        // 64129507534536714526 (TestManualCode.cpp:131; check digit computed
        // here).
        //   i  digit  p  c      i  digit  p  c
        //   1    6    3  3     11    3    6  7
        //   2    2    0  3     12    5    2  5
        //   3    5    4  2     13    7    9  1
        //   4    4    1  3     14    0    2  3
        //   5    1    2  0     15    5    1  4
        //   6    7    4  4     16    9    9  8
        //   7    6    3  2     17    2    7  1
        //   8    3    3  0     18    1    8  9
        //   9    5    8  8     19    4    0  9
        //  10    4    7  1     20    6    6  3   -> inverse 2
        assert!(is_valid(&digits("641295075345367145262")));
    }

    #[test]
    fn exactly_one_check_digit_is_valid() {
        let valid = (0..10u8)
            .filter(|&check| is_valid(&[3, 4, 9, 7, 0, 1, 1, 2, 3, 3, check]))
            .collect::<Vec<_>>();
        assert_eq!(valid, [2]);
    }

    #[test]
    fn detects_single_digit_errors_and_adjacent_swaps() {
        let code = digits(&with_check_digit("64129507534536714526"));
        assert!(is_valid(&code));
        for index in 0..code.len() {
            for replacement in 0..10 {
                let mut wrong = code.clone();
                wrong[index] = replacement;
                assert_eq!(is_valid(&wrong), wrong == code);
            }
        }
        for index in 1..code.len() {
            let mut swapped = code.clone();
            swapped.swap(index - 1, index);
            assert_eq!(is_valid(&swapped), swapped == code);
        }
    }

    #[test]
    fn multiplication_table_follows_the_group_law() {
        for (a, row) in MULTIPLY.iter().enumerate() {
            for (b, &value) in row.iter().enumerate() {
                assert_eq!(usize::from(value), dihedral(a, b), "{a} * {b}");
            }
        }
    }

    #[test]
    fn permutation_rows_are_powers_of_the_first() {
        for (index, row) in PERMUTE.iter().enumerate() {
            let next = PERMUTE[(index + 1) % PERMUTE.len()];
            for (digit, &value) in row.iter().enumerate() {
                assert_eq!(next[digit], PERMUTE[1][usize::from(value)]);
            }
        }
    }

    #[test]
    fn rejects_empty_and_non_digit_values() {
        assert!(!is_valid(&[]));
        assert!(!is_valid(&[10]));
        assert!(!is_valid(&[255, 0]));
    }
}
