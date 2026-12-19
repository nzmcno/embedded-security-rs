//! DNS-SD TXT record interpretation (RFC 6763 §6).
//!
//! A TXT RDATA is a sequence of `<length octet><bytes>` strings. DNS-SD
//! interprets each string as `key=value`, `key=` (empty value) or `key`
//! (boolean attribute, present = true). Keys compare case-insensitively;
//! only the first occurrence of a key counts; strings starting with `=` have
//! no key and are ignored; zero-length strings are ignored (RFC 6763 §6.4,
//! paraphrased).

use core::fmt;

/// A borrowed TXT RDATA. Construction never fails; use
/// [`Txt::is_well_formed`] to check structure. `Debug` is redacted.
#[derive(Clone, Copy)]
pub struct Txt<'a> {
    rdata: &'a [u8],
}

/// The value part of a DNS-SD TXT attribute.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TxtValue<'a> {
    /// The string had no `=`: boolean attribute, present means true.
    Boolean,
    /// The string was `key=`: attribute present with an empty value.
    Empty,
    /// The string was `key=value` with a non-empty value.
    Bytes(&'a [u8]),
}

/// One DNS-SD attribute. `Debug` shows the key but only the value length.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TxtEntry<'a> {
    /// Attribute key (bytes before the first `=`).
    pub key: &'a [u8],
    /// Attribute value.
    pub value: TxtValue<'a>,
}

impl TxtEntry<'_> {
    /// `true` if the key is non-empty printable US-ASCII (`0x20..=0x7E`)
    /// without `=`, as RFC 6763 §6.4 requires.
    pub fn key_is_valid(&self) -> bool {
        !self.key.is_empty() && self.key.iter().all(|&b| (0x20..=0x7E).contains(&b) && b != b'=')
    }
}

impl<'a> Txt<'a> {
    /// Wraps raw TXT RDATA.
    pub const fn new(rdata: &'a [u8]) -> Self {
        Self { rdata }
    }

    /// The raw RDATA bytes.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.rdata
    }

    /// Iterates over the raw character-strings. Stops early (without
    /// yielding the partial string) if a length octet overruns the RDATA.
    pub fn strings(&self) -> TxtStrings<'a> {
        TxtStrings { rest: self.rdata }
    }

    /// `true` if RDATA is non-empty and its strings exactly fill it
    /// (RFC 1035 §3.3.14; RFC 6763 §6.1 forbids an empty TXT RDATA).
    pub fn is_well_formed(&self) -> bool {
        if self.rdata.is_empty() {
            return false;
        }
        let mut rest = self.rdata;
        // Bounded: each step consumes at least one octet.
        while let Some((&len, tail)) = rest.split_first() {
            match tail.get(usize::from(len)..) {
                Some(next) => rest = next,
                None => return false,
            }
        }
        true
    }

    /// Iterates over DNS-SD attributes, skipping empty strings and strings
    /// that start with `=`. Duplicates are yielded; use [`Txt::get`] for
    /// first-occurrence semantics.
    pub fn entries(&self) -> TxtEntries<'a> {
        TxtEntries {
            strings: self.strings(),
        }
    }

    /// First attribute whose key equals `key` ignoring ASCII case.
    pub fn get(&self, key: &[u8]) -> Option<TxtValue<'a>> {
        self.entries()
            .find(|e| e.key.eq_ignore_ascii_case(key))
            .map(|e| e.value)
    }
}

impl fmt::Debug for Txt<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Txt")
            .field("len", &self.rdata.len())
            .field("strings", &self.strings().count())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for TxtValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Boolean => f.write_str("Boolean"),
            Self::Empty => f.write_str("Empty"),
            Self::Bytes(b) => write!(f, "Bytes(<{} octets>)", b.len()),
        }
    }
}

impl fmt::Debug for TxtEntry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxtEntry")
            .field("key_len", &self.key.len())
            .field("value", &self.value)
            .finish()
    }
}

/// Iterator over raw TXT character-strings.
#[derive(Clone)]
pub struct TxtStrings<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for TxtStrings<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let (&len, tail) = self.rest.split_first()?;
        let len = usize::from(len);
        match (tail.get(..len), tail.get(len..)) {
            (Some(s), Some(next)) => {
                self.rest = next;
                Some(s)
            }
            _ => {
                self.rest = &[];
                None
            }
        }
    }
}

/// Iterator over DNS-SD attributes.
#[derive(Clone)]
pub struct TxtEntries<'a> {
    strings: TxtStrings<'a>,
}

impl<'a> Iterator for TxtEntries<'a> {
    type Item = TxtEntry<'a>;

    fn next(&mut self) -> Option<TxtEntry<'a>> {
        // Bounded by the number of strings in the RDATA.
        for s in self.strings.by_ref() {
            if s.is_empty() || s.first() == Some(&b'=') {
                continue;
            }
            let entry = match s.iter().position(|&b| b == b'=') {
                None => TxtEntry {
                    key: s,
                    value: TxtValue::Boolean,
                },
                Some(i) => {
                    let key = s.get(..i).unwrap_or(&[]);
                    let value = s.get(i + 1..).unwrap_or(&[]);
                    TxtEntry {
                        key,
                        value: if value.is_empty() {
                            TxtValue::Empty
                        } else {
                            TxtValue::Bytes(value)
                        },
                    }
                }
            };
            return Some(entry);
        }
        None
    }
}

/// 64-bit FNV-1a over `bytes`.
///
/// Used only as a change-detection summary of TXT data. It is **not** a
/// cryptographic hash and must not be used for integrity or privacy.
/// Constants from the public FNV description (offset basis
/// 0xcbf29ce484222325, prime 0x100000001b3).
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::vec::Vec;

    // Synthetic TXT rdata, one string per line:
    // 0C 'r''p''=''i''p''p''/''p''r''i''n''t'  -> "rp=ipp/print" (12)
    // 05 'c''o''l''o''r'                        -> boolean "color"
    // 04 'n''o''t''='                           -> "not=" empty value
    // 00                                        -> empty string, ignored
    // 02 '=''x'                                 -> no key, ignored
    // 05 'R''P''=''z''z'                        -> duplicate key, ignored by get
    const RDATA: &[u8] = &[
        12, b'r', b'p', b'=', b'i', b'p', b'p', b'/', b'p', b'r', b'i', b'n', b't', 5, b'c', b'o',
        b'l', b'o', b'r', 4, b'n', b'o', b't', b'=', 0, 2, b'=', b'x', 5, b'R', b'P', b'=', b'z',
        b'z',
    ];

    #[test]
    fn entries_follow_rfc6763_rules() {
        let t = Txt::new(RDATA);
        assert!(t.is_well_formed());
        assert_eq!(t.strings().count(), 6);
        let e: Vec<TxtEntry<'_>> = t.entries().collect();
        assert_eq!(e.len(), 4);
        assert_eq!(e[0].key, b"rp");
        assert_eq!(e[0].value, TxtValue::Bytes(b"ipp/print"));
        assert_eq!(e[1].value, TxtValue::Boolean);
        assert_eq!(e[2].value, TxtValue::Empty);
        assert_eq!(t.get(b"RP"), Some(TxtValue::Bytes(b"ipp/print")), "first occurrence wins");
        assert_eq!(t.get(b"COLOR"), Some(TxtValue::Boolean));
        assert_eq!(t.get(b"missing"), None);
    }

    #[test]
    fn single_zero_octet_is_well_formed_and_empty() {
        let t = Txt::new(&[0]);
        assert!(t.is_well_formed());
        assert_eq!(t.entries().count(), 0);
    }

    #[test]
    fn empty_rdata_is_not_well_formed() {
        assert!(!Txt::new(&[]).is_well_formed());
    }

    #[test]
    fn overrun_is_not_well_formed_and_iteration_stops() {
        let t = Txt::new(&[2, b'a', b'b', 5, b'c']);
        assert!(!t.is_well_formed());
        assert_eq!(t.strings().count(), 1);
    }

    #[test]
    fn key_validity() {
        let ok = TxtEntry { key: b"txtvers", value: TxtValue::Boolean };
        let ctrl = TxtEntry { key: b"a\x01", value: TxtValue::Boolean };
        let hi = TxtEntry { key: &[0xC3, 0xA9], value: TxtValue::Boolean };
        assert!(ok.key_is_valid());
        assert!(!ctrl.key_is_valid());
        assert!(!hi.key_is_valid());
    }

    #[test]
    fn debug_hides_values() {
        let t = Txt::new(&[10, b's', b'n', b'=', b'S', b'E', b'C', b'R', b'E', b'T', b'1']);
        let e = t.entries().next().unwrap();
        let s = format!("{t:?} {e:?}");
        assert!(!s.contains("SECRET"));
    }

    #[test]
    fn fnv1a64_known_answers() {
        // Offset basis for the empty input (by definition of FNV-1a).
        assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
        // Hand derivation for "a" (0x61):
        // (0xcbf29ce484222325 ^ 0x61) = 0xcbf29ce484222344
        // 0xcbf29ce484222344 * 0x100000001b3 mod 2^64 = 0xaf63dc4c8601ec8c
        assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
    }
}
