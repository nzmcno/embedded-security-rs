//! Reads the text line by line, as `scripts/kconfig/confdata.c` of the kernel does.
//!
//! Types that hold a part of the text do not implement `Debug`, because it can contain
//! passwords.

use crate::symbol::{Symbol, ValueType, COUNT};
use crate::{Architecture, KernelVersion};

/// Largest text that is evaluated, in bytes.
pub const MAX_FILE_LEN: usize = 1 << 20;

/// Comments of the form `# end of ...` exist since this version.
const END_COMMENTS_SINCE: KernelVersion = KernelVersion::new(5, 2);

/// Value of a line that has an effect.
#[derive(Clone, Copy)]
pub(crate) enum Raw<'t> {
    /// `# CONFIG_X is not set`
    NotSet,
    No,
    Module,
    Yes,
    /// Digits, or the inner part of a string with its backslashes.
    Text(&'t [u8]),
}

impl Raw<'_> {
    /// Whether two lines have the same effect.
    fn same(self, other: Self) -> bool {
        match (self, other) {
            (Self::NotSet | Self::No, Self::NotSet | Self::No)
            | (Self::Module, Self::Module)
            | (Self::Yes, Self::Yes) => true,
            (Self::Text(one), Self::Text(two)) => one == two,
            _ => false,
        }
    }
}

/// Second assignment of an option.
#[derive(Clone, Copy)]
pub(crate) struct Duplicate {
    pub(crate) line: u32,
    pub(crate) conflicting: bool,
}

/// What the text says about one option.
#[derive(Clone, Copy)]
pub(crate) struct Slot<'t> {
    /// Last valid value.
    pub(crate) value: Option<Raw<'t>>,
    /// Line of `value`.
    pub(crate) line: u32,
    /// Last line that assigns the option again.
    pub(crate) duplicate: Option<Duplicate>,
    /// First line with a value that has no effect.
    pub(crate) invalid: Option<u32>,
}

impl Slot<'_> {
    const EMPTY: Self = Self {
        value: None,
        line: 0,
        duplicate: None,
        invalid: None,
    };
}

/// Lines that Kconfig ignores with a warning.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Unexpected {
    pub(crate) first: u32,
    pub(crate) count: u32,
}

/// Everything that one pass over the text collects.
pub(crate) struct Scan<'t> {
    slots: [Slot<'t>; COUNT],
    /// A heading that names Linux.
    pub(crate) linux_heading: bool,
    /// A heading that names something else.
    pub(crate) other_project: bool,
    pub(crate) version: Option<KernelVersion>,
    pub(crate) architecture: Option<Architecture>,
    /// Two headings name different versions.
    pub(crate) versions_differ: bool,
    /// Two headings name different architectures.
    pub(crate) architectures_differ: bool,
    end_comments: bool,
    end_of_kernel_hacking: bool,
    kernel_hacking: bool,
    security_options: bool,
    library_routines: bool,
    /// At least one line "is not set".
    pub(crate) has_not_set: bool,
    pub(crate) unexpected: Option<Unexpected>,
    /// First line with a NUL byte.
    pub(crate) nul: Option<u32>,
    /// The next line is the second line of a heading.
    in_heading: bool,
}

impl<'t> Scan<'t> {
    /// Reads the text. The caller limits its size.
    pub(crate) fn new(text: &'t [u8]) -> Self {
        let mut scan = Self {
            slots: [Slot::EMPTY; COUNT],
            linux_heading: false,
            other_project: false,
            version: None,
            architecture: None,
            versions_differ: false,
            architectures_differ: false,
            end_comments: false,
            end_of_kernel_hacking: false,
            kernel_hacking: false,
            security_options: false,
            library_routines: false,
            has_not_set: false,
            unexpected: None,
            nul: None,
            in_heading: false,
        };
        let mut number = 0u32;
        for line in text.split_inclusive(|&byte| byte == b'\n') {
            number = number.saturating_add(1);
            // A carriage return is removed only in front of a line feed.
            let line = match line {
                [start @ .., b'\r', b'\n'] | [start @ .., b'\n'] => start,
                _ => line,
            };
            let mut parts = line.split(|&byte| byte == 0);
            let line = parts.next().unwrap_or(line);
            if parts.next().is_some() && scan.nul.is_none() {
                scan.nul = Some(number);
            }
            if line.starts_with(b"#") {
                scan.comment(line, number);
                continue;
            }
            scan.in_heading = false;
            if !line.is_empty() {
                scan.assignment(line, number);
            }
        }
        scan
    }

    pub(crate) fn slot(&self, symbol: Symbol) -> Slot<'t> {
        self.slots
            .get(symbol as usize)
            .copied()
            .unwrap_or(Slot::EMPTY)
    }

    /// Whether the text has the end of a file that Kconfig wrote.
    pub(crate) fn has_end(&self, version: Option<KernelVersion>) -> bool {
        if self.end_comments {
            return self.end_of_kernel_hacking;
        }
        version.map_or(true, |version| version < END_COMMENTS_SINCE)
            && self.kernel_hacking
            && self.security_options
            && self.library_routines
    }

    fn comment(&mut self, line: &'t [u8], number: u32) {
        if self.in_heading {
            self.in_heading = false;
            self.heading(line);
        }
        if line.starts_with(b"# Automatically generated file")
            || line.starts_with(b"# Automatically generated make config")
        {
            self.in_heading = true;
            return;
        }
        if line.starts_with(b"# end of ") {
            self.end_comments = true;
        }
        match line {
            b"# end of Kernel hacking" => self.end_of_kernel_hacking = true,
            b"# Kernel hacking" => self.kernel_hacking = true,
            b"# Security options" => self.security_options = true,
            b"# Library routines" => self.library_routines = true,
            _ => self.not_set(line, number),
        }
    }

    /// Second line of a heading, such as `# Linux/arm64 6.1.0 Kernel Configuration`.
    fn heading(&mut self, line: &[u8]) {
        let Some(title) = line.strip_prefix(b"# ") else {
            return;
        };
        if !title.starts_with(b"Linux") {
            self.other_project = true;
            return;
        }
        let mut architecture = None;
        let mut version = None;
        if let Some(rest) = title.strip_prefix(b"Linux/") {
            let mut words = rest.split(|&byte| byte == b' ');
            architecture = words.next().map(Architecture::from_name);
            version = words.next().and_then(KernelVersion::from_text);
        } else if let Some(rest) = title.strip_prefix(b"Linux kernel version: ") {
            version = KernelVersion::from_text(rest);
        }
        if self.linux_heading {
            self.versions_differ |= self.version != version;
            self.architectures_differ |= self.architecture != architecture;
        } else {
            self.linux_heading = true;
            self.version = version;
            self.architecture = architecture;
        }
    }

    /// `# CONFIG_X is not set`.
    fn not_set(&mut self, line: &'t [u8], number: u32) {
        let Some(rest) = line
            .get(2..)
            .and_then(|rest| rest.strip_prefix(b"CONFIG_"))
        else {
            return;
        };
        let Some((name, text)) = split_once(rest, b' ') else {
            return;
        };
        if !text.starts_with(b"is not set") {
            return;
        }
        let exact = text == b"is not set" && line.starts_with(b"# ");
        self.has_not_set |= exact;
        let Some(symbol) = Symbol::find(name) else {
            return;
        };
        // Versions before 6.8 accept more text behind it, later ones do not. An option that
        // takes a text or a number gets no value from such a line.
        let is_switch = matches!(
            symbol.definition().value_type,
            ValueType::Bool | ValueType::Tristate
        );
        self.assign(symbol, (exact && is_switch).then_some(Raw::NotSet), number);
    }

    /// `CONFIG_X=value`.
    fn assignment(&mut self, line: &'t [u8], number: u32) {
        let parts = line
            .strip_prefix(b"CONFIG_")
            .and_then(|rest| split_once(rest, b'='))
            .filter(|(name, _)| is_name(name));
        let Some((name, value)) = parts else {
            let (first, count) = self
                .unexpected
                .map_or((number, 0), |lines| (lines.first, lines.count));
            self.unexpected = Some(Unexpected {
                first,
                count: count.saturating_add(1),
            });
            return;
        };
        if let Some(symbol) = Symbol::find(name) {
            let value = read_value(symbol.definition().value_type, value);
            self.assign(symbol, value, number);
        }
    }

    /// Stores a value. The last valid one counts; an invalid one changes nothing.
    fn assign(&mut self, symbol: Symbol, value: Option<Raw<'t>>, line: u32) {
        let Some(slot) = self.slots.get_mut(symbol as usize) else {
            return;
        };
        let Some(value) = value else {
            slot.invalid = slot.invalid.or(Some(line));
            return;
        };
        if let Some(before) = slot.value {
            let conflicting = slot
                .duplicate
                .is_some_and(|duplicate| duplicate.conflicting);
            slot.duplicate = Some(Duplicate {
                line,
                conflicting: conflicting || !before.same(value),
            });
        }
        slot.value = Some(value);
        slot.line = line;
    }
}

fn split_once(text: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let at = text.iter().position(|&byte| byte == separator)?;
    let (before, rest) = text.split_at_checked(at)?;
    Some((before, rest.get(1..)?))
}

fn is_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// `None` if Kconfig would give the option no value.
fn read_value(value_type: ValueType, value: &[u8]) -> Option<Raw<'_>> {
    match (value_type, value.first()?) {
        (ValueType::Bool | ValueType::Tristate, b'y') => Some(Raw::Yes),
        (ValueType::Bool | ValueType::Tristate, b'n') => Some(Raw::No),
        (ValueType::Tristate, b'm') => Some(Raw::Module),
        (ValueType::Bool | ValueType::Tristate, _) => None,
        (ValueType::Text, _) => quoted(value).map(Raw::Text),
        (ValueType::Integer, _) => is_integer(value).then_some(Raw::Text(value)),
        (ValueType::Hexadecimal, _) => {
            let digits = hexadecimal_digits(value);
            (!digits.is_empty() && digits.iter().all(u8::is_ascii_hexdigit))
                .then_some(Raw::Text(value))
        }
    }
}

/// Inner part of a string in double quotes, up to the first one without a backslash.
fn quoted(value: &[u8]) -> Option<&[u8]> {
    let inner = value.strip_prefix(b"\"")?;
    let mut escaped = false;
    let end = inner.iter().position(|&byte| {
        let ends = byte == b'"' && !escaped;
        escaped = byte == b'\\' && !escaped;
        ends
    })?;
    inner.get(..end)
}

fn is_integer(value: &[u8]) -> bool {
    let digits = value.strip_prefix(b"-").unwrap_or(value);
    match digits {
        [] => false,
        [b'0', _, ..] => false,
        _ => digits.iter().all(u8::is_ascii_digit),
    }
}

pub(crate) fn hexadecimal_digits(value: &[u8]) -> &[u8] {
    value
        .strip_prefix(b"0x")
        .or_else(|| value.strip_prefix(b"0X"))
        .unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_text(value: Option<Raw<'_>>, expected: &[u8]) -> bool {
        matches!(value, Some(Raw::Text(text)) if text == expected)
    }

    #[test]
    fn switches_by_first_letter() {
        assert!(matches!(read_value(ValueType::Bool, b"y"), Some(Raw::Yes)));
        assert!(matches!(read_value(ValueType::Bool, b"yes # x"), Some(Raw::Yes)));
        assert!(matches!(read_value(ValueType::Bool, b"n"), Some(Raw::No)));
        assert!(matches!(read_value(ValueType::Tristate, b"m"), Some(Raw::Module)));
        for value in [&b""[..], b"m", b"Y", b"1", b" y", b"\"y\""] {
            assert!(read_value(ValueType::Bool, value).is_none());
        }
    }

    #[test]
    fn strings() {
        let read = |value: &'static [u8]| read_value(ValueType::Text, value);
        assert!(is_text(read(b"\"\""), b""));
        assert!(is_text(read(b"\"a b\" rest"), b"a b"));
        assert!(is_text(read(b"\"a\\\"b\\\\\""), b"a\\\"b\\\\"));
        for value in [&b""[..], b"a", b"\"", b"\"a", b"\"a\\\"", b"'a'"] {
            assert!(read(value).is_none());
        }
    }

    #[test]
    fn numbers() {
        for value in [&b"0"[..], b"4096", b"-1"] {
            assert!(is_text(read_value(ValueType::Integer, value), value));
        }
        for value in [&b""[..], b"-", b"04096", b"4096 ", b"0x1000", b"y"] {
            assert!(read_value(ValueType::Integer, value).is_none());
        }
        for value in [&b"0x1"[..], b"1b6", b"0XB0"] {
            assert!(is_text(read_value(ValueType::Hexadecimal, value), value));
        }
        for value in [&b""[..], b"0x", b"0x1 ", b"g"] {
            assert!(read_value(ValueType::Hexadecimal, value).is_none());
        }
    }

    #[test]
    fn last_valid_line_counts() {
        let scan = Scan::new(b"CONFIG_DEVMEM=y\n# CONFIG_DEVMEM is not set\nCONFIG_DEVMEM=1\n");
        let slot = scan.slot(Symbol::Devmem);
        assert!(matches!(slot.value, Some(Raw::NotSet)));
        assert_eq!((slot.line, slot.invalid), (2, Some(3)));
        assert!(slot
            .duplicate
            .is_some_and(|duplicate| duplicate.line == 2 && duplicate.conflicting));

        let scan = Scan::new(b"CONFIG_DEVMEM=n\n# CONFIG_DEVMEM is not set\n");
        assert!(scan
            .slot(Symbol::Devmem)
            .duplicate
            .is_some_and(|duplicate| !duplicate.conflicting));
    }

    #[test]
    fn comments_and_near_misses() {
        for text in [
            &b"#CONFIG_DEVMEM is not set\n"[..],
            b"# CONFIG_DEVMEM=y\n",
            b"# CONFIG_DEVMEM\n",
            b"#\n",
            b"# \n",
        ] {
            let slot = Scan::new(text).slot(Symbol::Devmem);
            assert!(slot.value.is_none() && slot.invalid.is_none());
        }
        for text in [
            &b"# CONFIG_DEVMEM is not set yet\n"[..],
            b"#\tCONFIG_DEVMEM is not set\n",
            b"# CONFIG_DEVMEM is not set\r",
        ] {
            let slot = Scan::new(text).slot(Symbol::Devmem);
            assert!(slot.value.is_none());
            assert_eq!(slot.invalid, Some(1));
        }
    }

    #[test]
    fn line_ends_and_unexpected_lines() {
        let scan = Scan::new(b"CONFIG_DEVMEM=y\r\n\r\nCONFIG_NET=n");
        assert!(matches!(scan.slot(Symbol::Devmem).value, Some(Raw::Yes)));
        assert!(matches!(scan.slot(Symbol::Net).value, Some(Raw::No)));
        assert_eq!(scan.unexpected, None);

        let scan = Scan::new(b"\n CONFIG_DEVMEM=y\nCONFIG_NET =y\nCONFIG_NET\nCONFIG_=y\n");
        assert_eq!(scan.unexpected, Some(Unexpected { first: 2, count: 4 }));

        let scan = Scan::new(b"CONFIG_NET=y\0\nCONFIG_DEV\0MEM=y\n");
        assert_eq!(scan.nul, Some(1));
        assert!(matches!(scan.slot(Symbol::Net).value, Some(Raw::Yes)));
    }

    #[test]
    fn headings() {
        let scan = Scan::new(
            b"#\n# Automatically generated file; DO NOT EDIT.\n# Linux/arm 4.9.0 Kernel Configuration\n#\n",
        );
        assert!(scan.linux_heading && !scan.versions_differ && !scan.architectures_differ);
        assert_eq!(scan.version, Some(KernelVersion::new(4, 9)));
        assert_eq!(scan.architecture, Some(Architecture::Arm));

        let scan = Scan::new(
            b"#\n# Automatically generated make config: don't edit\n# Linux kernel version: 2.6.32\n",
        );
        assert!(scan.linux_heading);
        assert_eq!(scan.version, Some(KernelVersion::new(2, 6)));
        assert_eq!(scan.architecture, None);

        let scan = Scan::new(b"# Automatically generated file; DO NOT EDIT.\n# U-Boot 2024.01 Configuration\n");
        assert!(scan.other_project && !scan.linux_heading);
        for text in [
            &b"# U-Boot 2024.01 Configuration\n"[..],
            b"# Automatically generated by a script\n# Board\n",
            b"# Automatically generated file\nCONFIG_NET=y\n# Board\n",
        ] {
            assert!(!Scan::new(text).other_project);
        }
    }

    #[test]
    fn end_of_the_file() {
        let has_end = |text: &[u8], version| Scan::new(text).has_end(version);
        assert!(has_end(b"# end of General setup\n# end of Kernel hacking\n", None));
        assert!(!has_end(b"# end of General setup\n# Kernel hacking\n", None));
        let old = b"# Kernel hacking\n# Security options\n# Library routines\n";
        assert!(has_end(old, None));
        assert!(has_end(old, Some(KernelVersion::new(5, 1))));
        assert!(!has_end(old, Some(KernelVersion::new(5, 2))));
        assert!(!has_end(b"# Kernel hacking\n# Security options\n", None));
    }
}
