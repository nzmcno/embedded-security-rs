//! Name-lists (RFC 4251 sections 5 and 6).

use crate::Error;

/// Longest algorithm name (RFC 4251 section 6).
pub const MAX_NAME_LEN: usize = 64;

/// Most names accepted in one list. The RFC sets no limit; this one is the
/// crate's own and bounds the work of comparing lists.
pub const MAX_NAMES: usize = 256;

/// A comma-separated list of names in order of preference.
///
/// Every name is 1 to [`MAX_NAME_LEN`] printable US-ASCII bytes without a
/// comma. Repeated names are kept. Whether the part after an `@` is a domain
/// name is not checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NameList<'a>(&'a str);

impl<'a> NameList<'a> {
    /// Checks the contents of a name-list, without its length field. No bytes
    /// give an empty list.
    ///
    /// # Errors
    ///
    /// [`Error::EmptyName`], [`Error::NameTooLong`], [`Error::InvalidNameByte`]
    /// or [`Error::TooManyNames`].
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        Self::parse_with_limit(bytes, MAX_NAME_LEN)
    }

    /// Language tags follow section 5 only, which has no length limit.
    pub(crate) fn parse_language_tags(bytes: &'a [u8]) -> Result<Self, Error> {
        Self::parse_with_limit(bytes, usize::MAX)
    }

    fn parse_with_limit(bytes: &'a [u8], max_name_len: usize) -> Result<Self, Error> {
        if bytes.is_empty() {
            return Ok(Self(""));
        }
        for (index, name) in bytes.split(|&byte| byte == b',').enumerate() {
            if index >= MAX_NAMES {
                return Err(Error::TooManyNames);
            }
            if name.is_empty() {
                return Err(Error::EmptyName);
            }
            if name.len() > max_name_len {
                return Err(Error::NameTooLong);
            }
            if !name.iter().all(u8::is_ascii_graphic) {
                return Err(Error::InvalidNameByte);
            }
        }
        core::str::from_utf8(bytes)
            .map(Self)
            .map_err(|_| Error::InvalidNameByte)
    }

    /// The list as sent.
    #[must_use]
    pub const fn as_str(self) -> &'a str {
        self.0
    }

    /// `true` if there are no names.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0.is_empty()
    }

    /// Number of names, repetitions included.
    #[must_use]
    pub fn len(self) -> usize {
        self.iter().count()
    }

    /// The names in order of preference.
    pub fn iter(self) -> impl Iterator<Item = &'a str> + 'a {
        // Only the empty list yields an empty part.
        self.0.split(',').filter(|name| !name.is_empty())
    }

    /// The preferred name.
    #[must_use]
    pub fn first(self) -> Option<&'a str> {
        self.iter().next()
    }

    /// Whether `name` is in the list. Names are case-sensitive.
    #[must_use]
    pub fn contains(self, name: &str) -> bool {
        self.iter().any(|candidate| candidate == name)
    }

    /// The names without repetitions. At most [`MAX_NAMES`] squared
    /// comparisons.
    pub(crate) fn distinct(self) -> impl Iterator<Item = &'a str> + 'a {
        self.iter()
            .enumerate()
            .filter(move |&(index, name)| !self.iter().take(index).any(|earlier| earlier == name))
            .map(|(_, name)| name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    #[test]
    fn rfc_4251_examples() {
        // Section 5 lists (), ("zlib") and ("zlib,none").
        assert!(NameList::parse(b"").unwrap().is_empty());
        assert_eq!(NameList::parse(b"").unwrap().len(), 0);
        assert_eq!(NameList::parse(b"").unwrap().first(), None);
        assert_eq!(NameList::parse(b"zlib").unwrap().len(), 1);
        let list = NameList::parse(b"zlib,none").unwrap();
        assert_eq!(list.iter().collect::<Vec<_>>(), ["zlib", "none"]);
        assert_eq!(list.first(), Some("zlib"));
        assert_eq!(list.as_str(), "zlib,none");
    }

    #[test]
    fn empty_names_are_refused() {
        for bytes in [&b","[..], b",a", b"a,", b"a,,b"] {
            assert_eq!(NameList::parse(bytes), Err(Error::EmptyName));
        }
    }

    #[test]
    fn forbidden_bytes_are_refused() {
        for byte in [0, b'\t', b'\n', b' ', 0x7f, 0x80, 0xff] {
            assert_eq!(NameList::parse(&[b'a', byte]), Err(Error::InvalidNameByte));
        }
        assert!(NameList::parse(b"!~@").is_ok());
    }

    #[test]
    fn name_length_boundary() {
        let name = [b'a'; MAX_NAME_LEN + 1];
        assert!(NameList::parse(&name[..MAX_NAME_LEN]).is_ok());
        assert_eq!(NameList::parse(&name), Err(Error::NameTooLong));
        assert!(NameList::parse_language_tags(&name).is_ok());
    }

    #[test]
    fn name_count_boundary() {
        // n names of one byte take 2n - 1 bytes.
        let bytes = "a,".repeat(MAX_NAMES + 1);
        let longest = NameList::parse(&bytes.as_bytes()[..2 * MAX_NAMES - 1]).unwrap();
        assert_eq!(longest.len(), MAX_NAMES);
        assert_eq!(longest.distinct().count(), 1);
        assert_eq!(
            NameList::parse(&bytes.as_bytes()[..2 * MAX_NAMES + 1]),
            Err(Error::TooManyNames)
        );
    }

    #[test]
    fn lookup_is_exact_and_distinct_keeps_the_first() {
        let list = NameList::parse(b"b,a,b,c,a").unwrap();
        assert!(list.contains("c"));
        assert!(!list.contains("C"));
        assert!(!list.contains("b,a"));
        assert!(!list.contains(""));
        assert_eq!(list.distinct().collect::<String>(), "bac");
        assert_eq!(list.len(), 5);
    }
}
