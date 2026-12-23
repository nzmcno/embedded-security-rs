//! Lines and records. Nothing here is public or implements `Debug`, because
//! names can be secrets when a line is damaged.

use crate::password::{classify, PasswordState};
use crate::AccountFile;

/// One line without its line end.
pub(crate) struct Line<'a> {
    /// Counted from 1.
    pub(crate) number: u32,
    /// Text up to the first NUL byte, without a carriage return at the end.
    pub(crate) text: &'a [u8],
    /// Length in the file, without the newline.
    pub(crate) raw_len: usize,
    /// Whether a newline follows.
    pub(crate) terminated: bool,
    pub(crate) has_nul: bool,
    pub(crate) has_carriage_return: bool,
}

pub(crate) struct Lines<'a> {
    rest: &'a [u8],
    number: u32,
}

/// Splits a file into lines. Lazy, and linear in the input length.
pub(crate) const fn lines(bytes: &[u8]) -> Lines<'_> {
    Lines {
        rest: bytes,
        number: 0,
    }
}

impl<'a> Iterator for Lines<'a> {
    type Item = Line<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let end = self.rest.iter().position(|&byte| byte == b'\n');
        let (raw, rest) = match end {
            Some(end) => (self.rest.get(..end)?, self.rest.get(end + 1..)?),
            None => (self.rest, &b""[..]),
        };
        self.rest = rest;
        self.number = self.number.saturating_add(1);

        // C programs see the string end at the first NUL byte.
        let nul = raw.iter().position(|&byte| byte == 0);
        let text = nul.and_then(|at| raw.get(..at)).unwrap_or(raw);
        let without_return = text.strip_suffix(b"\r");
        Some(Line {
            number: self.number,
            text: without_return.unwrap_or(text),
            raw_len: raw.len(),
            terminated: end.is_some(),
            has_nul: nul.is_some(),
            has_carriage_return: without_return.is_some(),
        })
    }
}

/// A UID or GID, or another number, as the most tolerant reader sees it.
#[derive(Clone, Copy)]
pub(crate) struct Number {
    /// The value, modulo 2^32 as in musl. An empty field is 0. `None` if there
    /// is no digit where a number would start.
    pub(crate) value: Option<u32>,
    /// Whether every reader gets the same value: only digits, no additional
    /// leading zero, no overflow.
    pub(crate) plain: bool,
}

impl Number {
    pub(crate) fn parse(field: &[u8]) -> Self {
        if field.is_empty() {
            return Self {
                value: Some(0),
                plain: false,
            };
        }
        let mut rest = field;
        while let [b' ' | b'\t', tail @ ..] = rest {
            rest = tail;
        }
        let negative = rest.first() == Some(&b'-');
        if let [b'-' | b'+', tail @ ..] = rest {
            rest = tail;
        }

        let mut value = 0u32;
        let mut count = 0usize;
        let mut fits = true;
        for &byte in rest {
            if !byte.is_ascii_digit() {
                break;
            }
            let digit = u32::from(byte - b'0');
            fits &= value
                .checked_mul(10)
                .and_then(|value| value.checked_add(digit))
                .is_some();
            value = value.wrapping_mul(10).wrapping_add(digit);
            count += 1;
        }
        let leading_zero = count > 1 && field.first() == Some(&b'0');
        Self {
            value: (count > 0).then_some(if negative {
                value.wrapping_neg()
            } else {
                value
            }),
            plain: fits && count == field.len() && !leading_zero,
        }
    }

    pub(crate) fn is_zero(self) -> bool {
        self.value == Some(0)
    }
}

/// A line that some reader may take as an entry. Fields that the line does not
/// have are `None`. The text of the password field is not kept.
pub(crate) struct Record<'a> {
    pub(crate) line: u32,
    pub(crate) name: &'a [u8],
    pub(crate) password: Option<PasswordState>,
    /// passwd: UID, group: GID, shadow: day of the last change.
    pub(crate) id: Option<Number>,
    /// passwd only.
    pub(crate) primary_gid: Option<Number>,
    /// passwd only.
    pub(crate) shell: Option<&'a [u8]>,
    /// group only.
    pub(crate) members: Option<&'a [u8]>,
    pub(crate) field_count: usize,
    /// shadow only: whether every field after the password is empty or consists
    /// of digits. `true` for the other files.
    pub(crate) numbers_valid: bool,
}

impl<'a> Record<'a> {
    /// Returns `None` for blank lines and plain comments.
    pub(crate) fn parse(file: AccountFile, line: &Line<'a>) -> Option<Self> {
        if line.text.is_empty() {
            return None;
        }
        let mut fields = line.text.split(|&byte| byte == b':');
        let name = fields.next()?;
        let password = fields.next().map(|field| classify(field, file));
        let id = fields.next().map(Number::parse);

        // musl takes a comment for an entry if its fields fit.
        let could_be_entry = id.is_some_and(|id| id.value.is_some());
        if line.text.first() == Some(&b'#') && !could_be_entry {
            return None;
        }

        let mut record = Self {
            line: line.number,
            name,
            password,
            id,
            primary_gid: None,
            shell: None,
            members: None,
            field_count: line.text.split(|&byte| byte == b':').count(),
            numbers_valid: true,
        };
        match file {
            AccountFile::Passwd => {
                record.primary_gid = fields.next().map(Number::parse);
                // Skips the comment field and the home directory.
                record.shell = fields.nth(2);
            }
            AccountFile::Group => record.members = fields.next(),
            AccountFile::Shadow => {
                record.numbers_valid = line
                    .text
                    .split(|&byte| byte == b':')
                    .skip(2)
                    .all(|field| field.iter().all(u8::is_ascii_digit));
            }
        }
        Some(record)
    }

    /// Whether the account can be given a shell. An empty shell field means
    /// `/bin/sh` (`passwd(5)`); a missing one is judged alike.
    pub(crate) fn has_login_shell(&self) -> bool {
        !self
            .shell
            .is_some_and(|shell| NO_LOGIN_SHELLS.contains(&shell))
    }

    /// Whether the UID is 0 or unknown.
    pub(crate) fn may_be_superuser(&self) -> bool {
        !self
            .id
            .is_some_and(|id| id.value.is_some_and(|value| value != 0))
    }
}

/// Programs that do not let the user do anything. Compared as a whole, so that
/// another program with the name `nologin` counts as a shell.
const NO_LOGIN_SHELLS: [&[u8]; 9] = [
    b"/sbin/nologin",
    b"/usr/sbin/nologin",
    b"/bin/nologin",
    b"/usr/bin/nologin",
    b"/bin/false",
    b"/usr/bin/false",
    b"/bin/sync",
    b"/usr/bin/sync",
    b"/dev/null",
];

/// All records of a file.
pub(crate) fn records(file: AccountFile, bytes: &[u8]) -> impl Iterator<Item = Record<'_>> + '_ {
    lines(bytes).filter_map(move |line| Record::parse(file, &line))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn line_ends() {
        let all: Vec<_> = lines(b"a\n\nb\r\nc\0d\r\ne")
            .map(|line| {
                (
                    line.number,
                    line.text,
                    line.raw_len,
                    line.terminated,
                    line.has_nul,
                    line.has_carriage_return,
                )
            })
            .collect();
        let expected: [(u32, &[u8], usize, bool, bool, bool); 5] = [
            (1, b"a", 1, true, false, false),
            (2, b"", 0, true, false, false),
            (3, b"b", 2, true, false, true),
            // The carriage return is behind the end of the string.
            (4, b"c", 4, true, true, false),
            (5, b"e", 1, false, false, false),
        ];
        assert_eq!(all, expected);
        assert_eq!(lines(b"").count(), 0);
        assert_eq!(lines(b"\n").count(), 1);
    }

    #[test]
    fn numbers() {
        let cases: [(&[u8], Option<u32>, bool); 17] = [
            (b"0", Some(0), true),
            (b"1000", Some(1000), true),
            (b"4294967295", Some(u32::MAX), true),
            // 2^32 and 2^32 + 5
            (b"4294967296", Some(0), false),
            (b"4294967301", Some(5), false),
            (b"", Some(0), false),
            (b"00", Some(0), false),
            (b"010", Some(10), false),
            (b" 0", Some(0), false),
            (b"0 ", Some(0), false),
            (b"+0", Some(0), false),
            (b"-0", Some(0), false),
            (b"-1", Some(u32::MAX), false),
            (b"0x0", Some(0), false),
            (b"zero", None, false),
            (b"-", None, false),
            (b" ", None, false),
        ];
        for (field, value, plain) in cases {
            let number = Number::parse(field);
            assert_eq!((number.value, number.plain), (value, plain), "{field:?}");
        }
    }

    #[test]
    fn overflow_is_noticed_even_if_the_value_grows_back() {
        // 42949672960 = 10 * 2^32
        let number = Number::parse(b"42949672960");
        assert_eq!((number.value, number.plain), (Some(0), false));
    }

    #[test]
    fn passwd_fields() {
        let mut all = records(
            AccountFile::Passwd,
            b"user:x:7:8:comment:/home:/bin/sh\nshort:x:9\n",
        );
        let user = all.next().unwrap();
        assert!(user.name == b"user" && user.shell == Some(&b"/bin/sh"[..]));
        assert_eq!(user.id.and_then(|id| id.value), Some(7));
        assert_eq!(user.primary_gid.and_then(|gid| gid.value), Some(8));
        assert_eq!(user.field_count, 7);
        let short = all.next().unwrap();
        assert!(short.primary_gid.is_none() && short.shell.is_none());
        assert_eq!(short.field_count, 3);
        assert!(short.has_login_shell());
        assert!(all.next().is_none());
    }

    #[test]
    fn comments_are_entries_only_if_the_number_fits() {
        let count = |line: &[u8]| records(AccountFile::Passwd, line).count();
        assert_eq!(count(b"# plain text\n"), 0);
        assert_eq!(count(b"# note: see the wiki: page\n"), 0);
        assert_eq!(count(b"#root:x:0:0:root:/root:/bin/sh\n"), 1);
        assert_eq!(count(b"#root::\n"), 1);
    }
}
