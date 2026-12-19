//! Rule model: formats, confidence levels, byte patterns and rules.

use core::fmt;

/// Qualitative confidence of a rule. Ordered `Low < Medium < High`.
///
/// Policy for the built-in table: `High` = at least 6 distinctive bytes or a
/// structural cross-check; `Medium` = 3–5 distinctive bytes; `Low` = 1–2 bytes
/// or a textual heuristic. These are not probabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Confidence {
    /// Weak evidence (very short magic or heuristic); expect false positives.
    Low,
    /// Moderate evidence (short magic number).
    Medium,
    /// Strong evidence (long magic number or structural cross-check).
    High,
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// File formats known to the built-in table, plus [`Format::Custom`] for
/// caller rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Format {
    /// PNG image.
    Png,
    /// GIF image (87a or 89a).
    Gif,
    /// JPEG image (SOI marker followed by another marker).
    Jpeg,
    /// PDF document.
    Pdf,
    /// ZIP archive (also the container of JAR, APK, OOXML, ...; not distinguished).
    Zip,
    /// gzip stream with deflate compression.
    Gzip,
    /// 7z archive.
    SevenZip,
    /// xz stream.
    Xz,
    /// Zstandard frame.
    Zstd,
    /// ELF object or executable.
    Elf,
    /// Mach-O object (32- or 64-bit, either byte order; not fat binaries).
    MachO,
    /// PE image (MZ header whose `e_lfanew` points at `PE\0\0`).
    Pe,
    /// Starts with the MZ (DOS) magic but no PE signature was confirmed within
    /// the inspected bytes.
    MzExecutable,
    /// pcap capture file (microsecond or nanosecond, either byte order).
    Pcap,
    /// pcapng capture file.
    PcapNg,
    /// SQLite 3 database.
    Sqlite3,
    /// UF2 firmware block.
    Uf2,
    /// Espressif application image (weak; see `docs/design.md`).
    EspAppImage,
    /// Intel HEX text record (heuristic).
    IntelHex,
    /// CBOR data with the self-describe tag 55799.
    CborSelfDescribed,
    /// Caller-defined format identifier.
    Custom(u16),
}

impl Format {
    /// Short stable lowercase name (`"custom"` for [`Format::Custom`]).
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Gif => "gif",
            Self::Jpeg => "jpeg",
            Self::Pdf => "pdf",
            Self::Zip => "zip",
            Self::Gzip => "gzip",
            Self::SevenZip => "7z",
            Self::Xz => "xz",
            Self::Zstd => "zstd",
            Self::Elf => "elf",
            Self::MachO => "mach-o",
            Self::Pe => "pe",
            Self::MzExecutable => "mz",
            Self::Pcap => "pcap",
            Self::PcapNg => "pcapng",
            Self::Sqlite3 => "sqlite3",
            Self::Uf2 => "uf2",
            Self::EspAppImage => "esp-app-image",
            Self::IntelHex => "intel-hex",
            Self::CborSelfDescribed => "cbor",
            Self::Custom(_) => "custom",
        }
    }
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Custom(id) => write!(f, "custom({id})"),
            other => f.write_str(other.name()),
        }
    }
}

/// Optional structural check run on the inspected window after all patterns
/// matched. Receives at most `max_inspect` bytes. Must not panic; built-in
/// validators use only checked accesses.
pub type Validator = fn(&[u8]) -> bool;

/// Expected bytes at a fixed offset, optionally under a mask.
///
/// Byte `i` matches when `(data[offset + i] & mask[i]) == (bytes[i] & mask[i])`;
/// without a mask every bit must be equal. A pattern whose mask length differs
/// from its byte length, or whose bytes are empty, never matches (see
/// [`crate::validate_rules`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Pattern<'a> {
    offset: usize,
    bytes: &'a [u8],
    mask: Option<&'a [u8]>,
}

impl<'a> Pattern<'a> {
    /// Exact bytes at `offset`.
    #[must_use]
    pub const fn new(offset: usize, bytes: &'a [u8]) -> Self {
        Self {
            offset,
            bytes,
            mask: None,
        }
    }

    /// Bytes at `offset` compared under `mask` (same length as `bytes`).
    #[must_use]
    pub const fn masked(offset: usize, bytes: &'a [u8], mask: &'a [u8]) -> Self {
        Self {
            offset,
            bytes,
            mask: Some(mask),
        }
    }

    /// Offset of the first expected byte.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// Expected bytes.
    #[must_use]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Mask, if any.
    #[must_use]
    pub const fn mask(&self) -> Option<&'a [u8]> {
        self.mask
    }

    /// Offset one past the last expected byte; `None` on overflow.
    #[must_use]
    pub const fn end(&self) -> Option<usize> {
        self.offset.checked_add(self.bytes.len())
    }

    /// `true` when the pattern matches `window` (bounds-checked).
    #[must_use]
    pub fn matches(&self, window: &[u8]) -> bool {
        if self.bytes.is_empty() {
            return false;
        }
        let Some(end) = self.end() else {
            return false;
        };
        let Some(seg) = window.get(self.offset..end) else {
            return false;
        };
        match self.mask {
            None => seg == self.bytes,
            Some(mask) => {
                mask.len() == self.bytes.len()
                    && seg
                        .iter()
                        .zip(self.bytes)
                        .zip(mask)
                        .all(|((&d, &b), &m)| d & m == b & m)
            }
        }
    }
}

/// A rule: every pattern must match, then the optional validator must accept.
///
/// Built with `const fn`s so tables can live in `static`/`const` items:
///
/// ```rust,ignore
/// const FW_PATTERNS: &[Pattern<'static>] = &[Pattern::new(0, b"FWIMG1")];
/// const MY_RULES: &[Rule<'static>] = &[Rule::new(Format::Custom(1), Confidence::High, FW_PATTERNS)];
/// ```
#[derive(Clone, Copy)]
pub struct Rule<'a> {
    format: Format,
    confidence: Confidence,
    patterns: &'a [Pattern<'a>],
    validator: Option<Validator>,
}

impl<'a> Rule<'a> {
    /// A rule without validator.
    #[must_use]
    pub const fn new(format: Format, confidence: Confidence, patterns: &'a [Pattern<'a>]) -> Self {
        Self {
            format,
            confidence,
            patterns,
            validator: None,
        }
    }

    /// Adds a structural validator.
    #[must_use]
    pub const fn with_validator(self, validator: Validator) -> Self {
        Self {
            format: self.format,
            confidence: self.confidence,
            patterns: self.patterns,
            validator: Some(validator),
        }
    }

    /// Format reported on match.
    #[must_use]
    pub const fn format(&self) -> Format {
        self.format
    }

    /// Confidence reported on match.
    #[must_use]
    pub const fn confidence(&self) -> Confidence {
        self.confidence
    }

    /// Patterns that must all match.
    #[must_use]
    pub const fn patterns(&self) -> &'a [Pattern<'a>] {
        self.patterns
    }

    /// `true` when the rule has a validator.
    #[must_use]
    pub const fn has_validator(&self) -> bool {
        self.validator.is_some()
    }

    /// `true` when the rule matches `window` (the already-bounded inspected
    /// bytes). Rules without patterns never match.
    #[must_use]
    pub fn matches(&self, window: &[u8]) -> bool {
        !self.patterns.is_empty()
            && self.patterns.iter().all(|p| p.matches(window))
            && self.validator.map_or(true, |v| v(window))
    }
}

impl fmt::Debug for Rule<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rule")
            .field("format", &self.format)
            .field("confidence", &self.confidence)
            .field("patterns", &self.patterns)
            .field("has_validator", &self.validator.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn confidence_order() {
        assert!(Confidence::Low < Confidence::Medium);
        assert!(Confidence::Medium < Confidence::High);
        assert_eq!(Confidence::High.to_string(), "high");
    }

    #[test]
    fn format_names() {
        assert_eq!(Format::Png.name(), "png");
        assert_eq!(Format::Custom(9).name(), "custom");
        assert_eq!(Format::Custom(9).to_string(), "custom(9)");
        assert_eq!(Format::SevenZip.to_string(), "7z");
    }

    #[test]
    fn exact_pattern_bounds() {
        let p = Pattern::new(2, b"AB");
        assert!(p.matches(b"xxAB"));
        assert!(p.matches(b"xxABzz"));
        assert!(!p.matches(b"xxA"));
        assert!(!p.matches(b""));
        assert!(!p.matches(b"xxAC"));
        assert_eq!(p.end(), Some(4));
    }

    #[test]
    fn masked_pattern() {
        // Upper three bits must be zero.
        let p = Pattern::masked(0, &[0x00], &[0xE0]);
        assert!(p.matches(&[0x1F]));
        assert!(!p.matches(&[0x20]));
        // Mask length mismatch never matches.
        let bad = Pattern::masked(0, &[0x00, 0x00], &[0xFF]);
        assert!(!bad.matches(&[0, 0]));
    }

    #[test]
    fn empty_and_overflowing_patterns_never_match() {
        assert!(!Pattern::new(0, b"").matches(b"abc"));
        let far = Pattern::new(usize::MAX, b"A");
        assert_eq!(far.end(), None);
        assert!(!far.matches(b"A"));
    }

    fn reject_all(_: &[u8]) -> bool {
        false
    }

    #[test]
    fn rule_requires_all_patterns_and_validator() {
        let pats = [Pattern::new(0, b"AB"), Pattern::new(3, b"D")];
        let r = Rule::new(Format::Custom(1), Confidence::Medium, &pats);
        assert!(r.matches(b"ABCD"));
        assert!(!r.matches(b"ABCE"));
        let v = r.with_validator(reject_all);
        assert!(v.has_validator());
        assert!(!v.matches(b"ABCD"));
        let empty = Rule::new(Format::Custom(2), Confidence::High, &[]);
        assert!(!empty.matches(b"anything"));
    }

    #[test]
    fn rule_debug_does_not_panic() {
        let r = Rule::new(Format::Png, Confidence::High, &[]);
        assert!(std::format!("{r:?}").contains("Png"));
    }
}
