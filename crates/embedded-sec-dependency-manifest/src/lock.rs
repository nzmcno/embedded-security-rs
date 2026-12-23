//! Bounded, line-oriented reader for the `Cargo.lock` TOML subset.
//!
//! Supported subset (each line is trimmed of ASCII whitespace first):
//!
//! 1. empty lines and `#` comments are ignored;
//! 2. `[[package]]` starts a package stanza, and so does `[root]`: old Cargo
//!    versions wrote the root package there, and Cargo still reads it as a
//!    package in every lockfile version;
//! 3. any other `[table]` / `[[array.of.tables]]` header with bare/dotted
//!    names (`[A-Za-z0-9_.-]`) starts an ignored section (its key lines are
//!    still syntax-checked);
//! 4. `key = value` with a bare key (`[A-Za-z0-9_-]+`) and a value that is a
//!    basic string without backslash escapes, a decimal integer, `true` /
//!    `false`, or an array of such strings (may span lines; commas and a
//!    trailing comma are accepted, missing commas are tolerated); an optional
//!    trailing `# comment` is allowed;
//! 5. everything else (literal `'...'` strings, multi-line `"""` strings,
//!    escapes, inline tables, dotted or quoted keys, floats, dates) is
//!    rejected with [`LockErrorKind::UnsupportedSyntax`].
//!
//! Root key `version` is the lockfile format version. It must be the integer
//! `3` or `4` and appear at most once; any other value is rejected with
//! [`LockErrorKind::UnsupportedFormatVersion`] (fail closed: Cargo itself
//! refuses lockfile versions it does not understand, and this subset was
//! written against v3/v4), a repeat with [`LockErrorKind::DuplicateKey`].
//! Files without a root `version` (formats v1/v2) are read as before.
//! Interpreted package keys: `name`, `version` (both required), `source`,
//! `checksum`, `dependencies` (item count). Other package keys are ignored.
//! Syntax reference: TOML v1.0.0 (<https://toml.io/en/v1.0.0>).

use crate::{LockError, LockErrorKind};

/// Resource limits for [`LockReader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct LockLimits {
    /// Maximum line length in bytes (excluding the line ending).
    pub max_line_len: usize,
    /// Maximum number of lines.
    pub max_lines: u32,
    /// Maximum number of `[[package]]` and `[root]` stanzas.
    pub max_packages: u32,
    /// Maximum number of items in one array.
    pub max_array_items: u32,
}

impl LockLimits {
    /// 1024-byte lines, 200 000 lines, 4096 packages, 1024 array items.
    pub const DEFAULT: Self = Self::new(1024, 200_000, 4096, 1024);

    /// Explicit limits.
    #[must_use]
    pub const fn new(max_line_len: usize, max_lines: u32, max_packages: u32, max_array_items: u32) -> Self {
        Self {
            max_line_len,
            max_lines,
            max_packages,
            max_array_items,
        }
    }
}

impl Default for LockLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Classification of a package `source` string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SourceKind {
    /// No `source`: a path dependency or a workspace member.
    Local,
    /// `registry+...` (git-index registry, e.g. crates.io).
    Registry,
    /// `sparse+...` (sparse-index registry).
    SparseRegistry,
    /// `git+...`.
    Git,
    /// Any other scheme.
    Other,
}

impl SourceKind {
    /// Classifies an optional `source` value by its prefix.
    #[must_use]
    pub fn classify(source: Option<&[u8]>) -> Self {
        match source {
            None => Self::Local,
            Some(s) if s.starts_with(b"registry+") => Self::Registry,
            Some(s) if s.starts_with(b"sparse+") => Self::SparseRegistry,
            Some(s) if s.starts_with(b"git+") => Self::Git,
            Some(_) => Self::Other,
        }
    }
}

/// One `[[package]]` or `[root]` stanza, borrowing the lockfile text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct LockPackage<'a> {
    /// Package name.
    pub name: &'a [u8],
    /// Version string (not semver-validated).
    pub version: &'a [u8],
    /// `source` string, `None` for local packages.
    pub source: Option<&'a [u8]>,
    /// `checksum` string (not validated as hex).
    pub checksum: Option<&'a [u8]>,
    /// Number of items in `dependencies`.
    pub dependency_count: u32,
    /// 1-based line of the stanza header.
    pub line: u32,
}

impl<'a> LockPackage<'a> {
    const PLACEHOLDER: Self = Self {
        name: b"",
        version: b"",
        source: None,
        checksum: None,
        dependency_count: 0,
        line: 0,
    };

    /// Creates a package record (e.g. from another metadata source).
    #[must_use]
    pub const fn new(name: &'a [u8], version: &'a [u8], source: Option<&'a [u8]>, checksum: Option<&'a [u8]>) -> Self {
        Self {
            name,
            version,
            source,
            checksum,
            dependency_count: 0,
            line: 0,
        }
    }

    /// Classification of `source`.
    #[must_use]
    pub fn source_kind(&self) -> SourceKind {
        SourceKind::classify(self.source)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Root,
    Package,
    Other,
}

#[derive(Debug, Clone, Copy)]
struct Builder<'a> {
    name: Option<&'a [u8]>,
    version: Option<&'a [u8]>,
    source: Option<&'a [u8]>,
    checksum: Option<&'a [u8]>,
    dependencies_seen: bool,
    dependency_count: u32,
    line: u32,
}

impl<'a> Builder<'a> {
    const fn new(line: u32) -> Self {
        Self {
            name: None,
            version: None,
            source: None,
            checksum: None,
            dependencies_seen: false,
            dependency_count: 0,
            line,
        }
    }

    fn finish(self) -> Result<LockPackage<'a>, LockError> {
        let name = self
            .name
            .ok_or(LockError::new(self.line, LockErrorKind::MissingName))?;
        let version = self
            .version
            .ok_or(LockError::new(self.line, LockErrorKind::MissingVersion))?;
        Ok(LockPackage {
            name,
            version,
            source: self.source,
            checksum: self.checksum,
            dependency_count: self.dependency_count,
            line: self.line,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value<'a> {
    Str(&'a [u8]),
    Int(u64),
    Bool,
    Array { closed: bool, items: u32 },
}

#[derive(Debug, Clone, Copy)]
struct OpenArray {
    counts_dependencies: bool,
    items: u32,
}

/// Streaming reader yielding one [`LockPackage`] per `[[package]]` or `[root]` stanza.
///
/// The iterator yields `Err` once and then fuses.
#[derive(Debug, Clone)]
pub struct LockReader<'a> {
    rest: &'a [u8],
    line_no: u32,
    limits: LockLimits,
    section: Section,
    current: Option<Builder<'a>>,
    array: Option<OpenArray>,
    packages: u32,
    format_version: Option<u64>,
    done: bool,
}

impl<'a> LockReader<'a> {
    /// Creates a reader over the whole lockfile text.
    #[must_use]
    pub const fn new(text: &'a [u8], limits: LockLimits) -> Self {
        Self {
            rest: text,
            line_no: 0,
            limits,
            section: Section::Root,
            current: None,
            array: None,
            packages: 0,
            format_version: None,
            done: false,
        }
    }

    /// Root `version = N` seen so far (Cargo writes it on the first lines;
    /// absent in format v1/v2 lockfiles). Only `3` or `4` are accepted; see
    /// [`LockErrorKind::UnsupportedFormatVersion`].
    #[must_use]
    pub const fn format_version(&self) -> Option<u64> {
        self.format_version
    }

    /// Lines consumed so far.
    #[must_use]
    pub const fn lines_read(&self) -> u32 {
        self.line_no
    }

    fn err(&self, kind: LockErrorKind) -> LockError {
        LockError::new(self.line_no, kind)
    }

    fn next_line(&mut self) -> Result<Option<&'a [u8]>, LockError> {
        if self.rest.is_empty() {
            return Ok(None);
        }
        self.line_no = self.line_no.saturating_add(1);
        if self.line_no > self.limits.max_lines {
            return Err(self.err(LockErrorKind::TooManyLines));
        }
        let (line, tail) = match self.rest.iter().position(|&b| b == b'\n') {
            Some(i) => (
                self.rest.get(..i).unwrap_or(&[]),
                self.rest.get(i + 1..).unwrap_or(&[]),
            ),
            None => (self.rest, &[][..]),
        };
        self.rest = tail;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.len() > self.limits.max_line_len {
            return Err(self.err(LockErrorKind::LineTooLong));
        }
        Ok(Some(line))
    }

    /// Advances to the next complete package. Bounded by the line limit.
    fn step(&mut self) -> Result<Option<LockPackage<'a>>, LockError> {
        loop {
            let Some(line) = self.next_line()? else {
                if self.array.is_some() {
                    return Err(self.err(LockErrorKind::UnterminatedArray));
                }
                return match self.current.take() {
                    Some(b) => b.finish().map(Some),
                    None => Ok(None),
                };
            };

            if let Some(mut open) = self.array {
                let max = self.limits.max_array_items;
                let closed = scan_array(line, &mut open.items, max).map_err(|k| self.err(k))?;
                if open.counts_dependencies {
                    if let Some(b) = self.current.as_mut() {
                        b.dependency_count = open.items;
                    }
                }
                self.array = if closed { None } else { Some(open) };
                continue;
            }

            let t = line.trim_ascii();
            if t.is_empty() || t.first() == Some(&b'#') {
                continue;
            }

            if t.first() == Some(&b'[') {
                let is_package = parse_header(t).map_err(|k| self.err(k))?;
                let finished = self.current.take();
                if is_package {
                    self.packages = self.packages.saturating_add(1);
                    if self.packages > self.limits.max_packages {
                        return Err(self.err(LockErrorKind::TooManyPackages));
                    }
                    self.section = Section::Package;
                    self.current = Some(Builder::new(self.line_no));
                } else {
                    self.section = Section::Other;
                }
                if let Some(b) = finished {
                    return b.finish().map(Some);
                }
                continue;
            }

            let (key, value_text) = split_key_value(t).map_err(|k| self.err(k))?;
            let value =
                parse_value(value_text, self.limits.max_array_items).map_err(|k| self.err(k))?;
            if let Value::Array { closed: false, items } = value {
                self.array = Some(OpenArray {
                    counts_dependencies: self.section == Section::Package && key == b"dependencies",
                    items,
                });
            }
            match self.section {
                Section::Root => {
                    if key == b"version" {
                        if self.format_version.is_some() {
                            return Err(self.err(LockErrorKind::DuplicateKey));
                        }
                        match value {
                            Value::Int(v @ (3 | 4)) => self.format_version = Some(v),
                            _ => return Err(self.err(LockErrorKind::UnsupportedFormatVersion)),
                        }
                    }
                }
                Section::Package => {
                    let line_no = self.line_no;
                    if let Some(b) = self.current.as_mut() {
                        apply_package_key(b, key, value).map_err(|k| LockError::new(line_no, k))?;
                    }
                }
                Section::Other => {}
            }
        }
    }
}

impl<'a> Iterator for LockReader<'a> {
    type Item = Result<LockPackage<'a>, LockError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.step() {
            Ok(Some(p)) => Some(Ok(p)),
            Ok(None) => {
                self.done = true;
                None
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

fn set_once<'a>(slot: &mut Option<&'a [u8]>, value: Value<'a>) -> Result<(), LockErrorKind> {
    let Value::Str(s) = value else {
        return Err(LockErrorKind::UnsupportedSyntax);
    };
    if slot.is_some() {
        return Err(LockErrorKind::DuplicateKey);
    }
    *slot = Some(s);
    Ok(())
}

fn apply_package_key<'a>(b: &mut Builder<'a>, key: &[u8], value: Value<'a>) -> Result<(), LockErrorKind> {
    match key {
        b"name" => set_once(&mut b.name, value),
        b"version" => set_once(&mut b.version, value),
        b"source" => set_once(&mut b.source, value),
        b"checksum" => set_once(&mut b.checksum, value),
        b"dependencies" => {
            let Value::Array { items, .. } = value else {
                return Err(LockErrorKind::UnsupportedSyntax);
            };
            if b.dependencies_seen {
                return Err(LockErrorKind::DuplicateKey);
            }
            b.dependencies_seen = true;
            b.dependency_count = items;
            Ok(())
        }
        _ => Ok(()),
    }
}

const fn is_bare_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// `true` for `[[package]]` and `[root]`, `false` for any other supported
/// header.
fn parse_header(t: &[u8]) -> Result<bool, LockErrorKind> {
    let (double, inner_and_rest) = match t.strip_prefix(b"[[") {
        Some(rest) => (true, rest),
        None => (false, t.strip_prefix(b"[").unwrap_or(t)),
    };
    let close: &[u8] = if double { b"]]" } else { b"]" };
    let end = inner_and_rest
        .windows(close.len())
        .position(|w| w == close)
        .ok_or(LockErrorKind::UnsupportedSyntax)?;
    let inner = inner_and_rest.get(..end).unwrap_or(&[]).trim_ascii();
    let after = inner_and_rest.get(end + close.len()..).unwrap_or(&[]);
    expect_end(after)?;
    if inner.is_empty() || !inner.iter().all(|&b| is_bare_key_byte(b) || b == b'.') {
        return Err(LockErrorKind::UnsupportedSyntax);
    }
    Ok(if double { inner == b"package" } else { inner == b"root" })
}

fn split_key_value(t: &[u8]) -> Result<(&[u8], &[u8]), LockErrorKind> {
    let key_len = t.iter().take_while(|&&b| is_bare_key_byte(b)).count();
    if key_len == 0 {
        return Err(LockErrorKind::UnsupportedSyntax);
    }
    let key = t.get(..key_len).unwrap_or(&[]);
    let rest = t.get(key_len..).unwrap_or(&[]).trim_ascii_start();
    let value = rest
        .strip_prefix(b"=")
        .ok_or(LockErrorKind::UnsupportedSyntax)?
        .trim_ascii_start();
    Ok((key, value))
}

/// Only whitespace or a `#` comment may follow a value.
fn expect_end(rest: &[u8]) -> Result<(), LockErrorKind> {
    let rest = rest.trim_ascii_start();
    if rest.is_empty() || rest.first() == Some(&b'#') {
        Ok(())
    } else {
        Err(LockErrorKind::UnsupportedSyntax)
    }
}

/// Parses `"..."` at the start of `v`; returns (content, remainder).
fn parse_basic_string(v: &[u8]) -> Result<(&[u8], &[u8]), LockErrorKind> {
    if v.starts_with(b"\"\"\"") {
        return Err(LockErrorKind::UnsupportedSyntax);
    }
    let body = v.strip_prefix(b"\"").ok_or(LockErrorKind::UnsupportedSyntax)?;
    for (i, &b) in body.iter().enumerate() {
        match b {
            b'"' => {
                let content = body.get(..i).unwrap_or(&[]);
                let rest = body.get(i + 1..).unwrap_or(&[]);
                return Ok((content, rest));
            }
            b'\\' => return Err(LockErrorKind::UnsupportedSyntax),
            b'\t' => {}
            0x00..=0x1f | 0x7f => return Err(LockErrorKind::InvalidString),
            _ => {}
        }
    }
    Err(LockErrorKind::InvalidString)
}

/// Scans array content (after `[` or a continuation line). Returns `true`
/// once `]` closed the array.
fn scan_array(fragment: &[u8], items: &mut u32, max_items: u32) -> Result<bool, LockErrorKind> {
    let mut rest = fragment;
    // Bounded: each iteration consumes at least one byte or returns.
    loop {
        rest = rest.trim_ascii_start();
        match rest.first() {
            None | Some(b'#') => return Ok(false),
            Some(b',') => rest = rest.get(1..).unwrap_or(&[]),
            Some(b']') => {
                expect_end(rest.get(1..).unwrap_or(&[]))?;
                return Ok(true);
            }
            Some(b'"') => {
                let (_, after) = parse_basic_string(rest)?;
                *items = items.saturating_add(1);
                if *items > max_items {
                    return Err(LockErrorKind::TooManyArrayItems);
                }
                rest = after;
            }
            Some(_) => return Err(LockErrorKind::UnsupportedSyntax),
        }
    }
}

fn parse_value(v: &[u8], max_array_items: u32) -> Result<Value<'_>, LockErrorKind> {
    match v.first() {
        Some(b'"') => {
            let (s, rest) = parse_basic_string(v)?;
            expect_end(rest)?;
            Ok(Value::Str(s))
        }
        Some(b'[') => {
            let mut items = 0u32;
            let closed = scan_array(v.get(1..).unwrap_or(&[]), &mut items, max_array_items)?;
            Ok(Value::Array { closed, items })
        }
        Some(b't') | Some(b'f') => {
            let rest = v
                .strip_prefix(b"true")
                .or_else(|| v.strip_prefix(b"false"))
                .ok_or(LockErrorKind::UnsupportedSyntax)?;
            if rest.first().is_some_and(|b| is_bare_key_byte(*b)) {
                return Err(LockErrorKind::UnsupportedSyntax);
            }
            expect_end(rest)?;
            Ok(Value::Bool)
        }
        Some(b'0'..=b'9') => {
            let digits = v.iter().take_while(|b| b.is_ascii_digit()).count();
            let mut n: u64 = 0;
            for &d in v.get(..digits).unwrap_or(&[]) {
                n = n
                    .checked_mul(10)
                    .and_then(|n| n.checked_add(u64::from(d - b'0')))
                    .ok_or(LockErrorKind::UnsupportedSyntax)?;
            }
            expect_end(v.get(digits..).unwrap_or(&[]))?;
            Ok(Value::Int(n))
        }
        _ => Err(LockErrorKind::UnsupportedSyntax),
    }
}

/// Fixed-capacity table of packages loaded from a lockfile.
///
/// RAM estimate: `N * size_of::<LockPackage>()` (≈ 44 bytes on 32-bit) + 16.
#[derive(Debug, Clone)]
pub struct PackageTable<'a, const N: usize> {
    items: [LockPackage<'a>; N],
    len: usize,
    format_version: Option<u64>,
}

impl<'a, const N: usize> PackageTable<'a, N> {
    /// Empty table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [LockPackage::PLACEHOLDER; N],
            len: 0,
            format_version: None,
        }
    }

    /// Reads every package of `text` into the table (appending).
    ///
    /// # Errors
    ///
    /// Reader errors, or [`LockErrorKind::TableFull`] (with the stanza line)
    /// when more than `N` packages are present. Packages read before the
    /// error stay in the table.
    pub fn load(&mut self, text: &'a [u8], limits: &LockLimits) -> Result<usize, LockError> {
        let mut reader = LockReader::new(text, *limits);
        for item in &mut reader {
            let package = item?;
            self.push(package)
                .map_err(|()| LockError::new(package.line, LockErrorKind::TableFull))?;
        }
        self.format_version = reader.format_version();
        Ok(self.len)
    }

    /// Appends a package; `Err(())` when full.
    #[allow(clippy::result_unit_err)]
    pub fn push(&mut self, package: LockPackage<'a>) -> Result<(), ()> {
        let slot = self.items.get_mut(self.len).ok_or(())?;
        *slot = package;
        self.len += 1;
        Ok(())
    }

    /// Stored packages.
    #[must_use]
    pub fn packages(&self) -> &[LockPackage<'a>] {
        self.items.get(..self.len).unwrap_or(&[])
    }

    /// Lockfile format version from the last [`PackageTable::load`].
    #[must_use]
    pub const fn format_version(&self) -> Option<u64> {
        self.format_version
    }

    /// Number of stored packages.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl<const N: usize> Default for PackageTable<'_, N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const LOCK: &[u8] = b"\
# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = \"demo-app\"
version = \"0.1.0\"
dependencies = [
 \"demo-core\",
 \"demo-util 0.2.0\",
]

[[package]]
name = \"demo-core\"
version = \"1.0.0\"
source = \"registry+https://github.com/rust-lang/crates.io-index\"
checksum = \"0000000000000000000000000000000000000000000000000000000000000000\"
dependencies = [\"demo-util 0.2.0\"]

[[package]]
name = \"demo-util\"
version = \"0.2.0\"
source = \"git+https://example.invalid/demo-util?rev=abc#abc\"
";

    fn read_all(text: &[u8]) -> Result<Vec<LockPackage<'_>>, LockError> {
        LockReader::new(text, LockLimits::DEFAULT).collect()
    }

    #[test]
    fn reads_synthetic_lockfile() {
        let mut r = LockReader::new(LOCK, LockLimits::DEFAULT);
        let pkgs: Vec<LockPackage<'_>> = r.by_ref().map(|p| p.unwrap()).collect();
        assert_eq!(r.format_version(), Some(4));
        assert_eq!(pkgs.len(), 3);
        assert_eq!(pkgs[0].name, b"demo-app");
        assert_eq!(pkgs[0].source, None);
        assert_eq!(pkgs[0].source_kind(), SourceKind::Local);
        assert_eq!(pkgs[0].dependency_count, 2);
        assert_eq!(pkgs[0].line, 5);
        assert_eq!(pkgs[1].source_kind(), SourceKind::Registry);
        assert_eq!(pkgs[1].dependency_count, 1);
        assert!(pkgs[1].checksum.is_some());
        assert_eq!(pkgs[2].source_kind(), SourceKind::Git);
        assert_eq!(pkgs[2].checksum, None);
    }

    #[test]
    fn crlf_and_comments_and_other_sections() {
        let text = b"version = 3\r\n[[package]]\r\nname = \"a\" # trailing comment\r\nversion = \"1\"\r\nreplace = \"x\"\r\n\r\n[metadata]\r\n\"checksum a\" = \"x\"\r\n";
        // Quoted keys are outside the subset, even in ignored sections.
        let err = read_all(text).unwrap_err();
        assert_eq!(err.kind, LockErrorKind::UnsupportedSyntax);
        assert_eq!(err.line, 8);

        let text = b"version = 3\r\n[[package]]\r\nname = \"a\" # c\r\nversion = \"1\"\r\n[[patch.unused]]\r\nname = \"p\"\r\nversion = \"9\"\r\n";
        let pkgs = read_all(text).unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, b"a");
    }

    #[test]
    fn root_table_is_a_package() {
        let text = b"version = 4\n[root]\nname = \"app\"\nversion = \"1.0.0\"\nsource = \"git+https://example.invalid/x#0\"\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n";
        let pkgs = read_all(text).unwrap();
        assert_eq!(pkgs.len(), 2);
        assert_eq!((pkgs[0].name, pkgs[0].line), (&b"app"[..], 2));
        assert_eq!(pkgs[0].source_kind(), SourceKind::Git);
        assert_eq!(pkgs[1].name, b"a");

        let err = read_all(b"[root]\nversion = \"1.0.0\"\n").unwrap_err();
        assert_eq!((err.kind, err.line), (LockErrorKind::MissingName, 1));
        // Cargo rejects these two; here they are ignored sections.
        assert!(read_all(b"[[root]]\nname = \"a\"\n[package]\nname = \"b\"\n").unwrap().is_empty());
    }

    #[test]
    fn unsupported_syntax_rejected_with_line() {
        let cases: &[(&[u8], LockErrorKind, u32)] = &[
            (b"[[package]]\nname = 'lit'\n", LockErrorKind::UnsupportedSyntax, 2),
            (b"[[package]]\nname = \"a\\\"b\"\n", LockErrorKind::UnsupportedSyntax, 2),
            (b"[[package]]\nname = \"\"\"x\"\"\"\n", LockErrorKind::UnsupportedSyntax, 2),
            (b"[[package]]\nname = { a = 1 }\n", LockErrorKind::UnsupportedSyntax, 2),
            (b"[[package]]\na.b = \"x\"\n", LockErrorKind::UnsupportedSyntax, 2),
            (b"[[package]]\nname = \"a\" trailing\n", LockErrorKind::UnsupportedSyntax, 2),
            (b"[[package]]\nname = 1.5\n", LockErrorKind::UnsupportedSyntax, 2),
            (b"[[package]]\nname = \"unterminated\n", LockErrorKind::InvalidString, 2),
            (b"[[package]]\nname = \"a\x01\"\n", LockErrorKind::InvalidString, 2),
            (b"[[package\n", LockErrorKind::UnsupportedSyntax, 1),
            (b"[]\n", LockErrorKind::UnsupportedSyntax, 1),
            (b"[[package]] x\n", LockErrorKind::UnsupportedSyntax, 1),
            (b"novalue\n", LockErrorKind::UnsupportedSyntax, 1),
            (b"[[package]]\nname = 1\n", LockErrorKind::UnsupportedSyntax, 2),
            (b"version = truex\n", LockErrorKind::UnsupportedSyntax, 1),
        ];
        for (text, kind, line) in cases {
            let err = read_all(text).unwrap_err();
            assert_eq!((err.kind, err.line), (*kind, *line), "{text:?}");
        }
    }

    #[test]
    fn stanza_errors() {
        let err = read_all(b"[[package]]\nversion = \"1\"\n").unwrap_err();
        assert_eq!((err.kind, err.line), (LockErrorKind::MissingName, 1));
        let err = read_all(b"[[package]]\nname = \"a\"\n[[package]]\nname = \"b\"\nversion = \"1\"\n").unwrap_err();
        assert_eq!((err.kind, err.line), (LockErrorKind::MissingVersion, 1));
        let err = read_all(b"[[package]]\nname = \"a\"\nname = \"b\"\n").unwrap_err();
        assert_eq!((err.kind, err.line), (LockErrorKind::DuplicateKey, 3));
        let err = read_all(b"[[package]]\nname = \"a\"\nversion = \"1\"\ndependencies = [\n \"x\",\n").unwrap_err();
        assert_eq!(err.kind, LockErrorKind::UnterminatedArray);
    }

    #[test]
    fn iterator_fuses_after_error() {
        let mut r = LockReader::new(b"[[package]]\nname = 'x'\n[[package]]\nname = \"a\"\nversion = \"1\"\n", LockLimits::DEFAULT);
        assert!(matches!(r.next(), Some(Err(_))));
        assert!(r.next().is_none());
        assert!(r.next().is_none());
    }

    #[test]
    fn limits() {
        let tiny = LockLimits::new(16, 3, 1, 2);
        let err = read_all_with(b"name = \"0123456789abc\"\n", tiny).unwrap_err();
        assert_eq!(err.kind, LockErrorKind::LineTooLong);
        let err = read_all_with(b"\n\n\n\n", tiny).unwrap_err();
        assert_eq!((err.kind, err.line), (LockErrorKind::TooManyLines, 4));
        let err = read_all_with(b"[[package]]\n[[package]]\n", tiny).unwrap_err();
        assert_eq!(err.kind, LockErrorKind::TooManyPackages);
        let err = read_all_with(b"x = [\"a\",\"b\",\"c\"]\n", LockLimits::new(64, 10, 1, 2)).unwrap_err();
        assert_eq!(err.kind, LockErrorKind::TooManyArrayItems);
        assert!(read_all_with(b"x = [\"a\",\"b\",]\n", LockLimits::new(64, 10, 1, 2)).is_ok());
        assert!(read_all(b"").unwrap().is_empty());
    }

    #[test]
    fn root_format_version_restricted_to_3_or_4() {
        for (text, version) in [(&b"version = 3\n"[..], 3u64), (&b"# c\nversion = 4 # v4\n"[..], 4)] {
            let mut r = LockReader::new(text, LockLimits::DEFAULT);
            assert!(r.next().is_none());
            assert_eq!(r.format_version(), Some(version));
        }
        // No root version (formats v1/v2): accepted, reported as None.
        let mut r = LockReader::new(b"[[package]]\nname = \"a\"\nversion = \"1\"\n", LockLimits::DEFAULT);
        assert!(matches!(r.next(), Some(Ok(_))));
        assert_eq!(r.format_version(), None);
        let cases: &[(&[u8], LockErrorKind, u32)] = &[
            (b"version = 0\n", LockErrorKind::UnsupportedFormatVersion, 1),
            (b"version = 1\n", LockErrorKind::UnsupportedFormatVersion, 1),
            (b"version = 2\n", LockErrorKind::UnsupportedFormatVersion, 1),
            (b"version = 5\n", LockErrorKind::UnsupportedFormatVersion, 1),
            (b"version = 18446744073709551615\n", LockErrorKind::UnsupportedFormatVersion, 1),
            (b"\nversion = \"4\"\n", LockErrorKind::UnsupportedFormatVersion, 2),
            (b"version = true\n", LockErrorKind::UnsupportedFormatVersion, 1),
            (b"version = [\"4\"]\n", LockErrorKind::UnsupportedFormatVersion, 1),
            (b"version = 4\nversion = 4\n", LockErrorKind::DuplicateKey, 2),
            (b"version = 4\nversion = 9\n", LockErrorKind::DuplicateKey, 2),
        ];
        for (text, kind, line) in cases {
            let err = read_all(text).unwrap_err();
            assert_eq!((err.kind, err.line), (*kind, *line), "{text:?}");
        }
        // `version` keys outside the root section are not the format version.
        let text = b"version = 4\n[metadata]\nversion = 99\n[[package]]\nname = \"a\"\nversion = \"7\"\n";
        let mut r = LockReader::new(text, LockLimits::DEFAULT);
        assert_eq!(r.next().unwrap().unwrap().version, b"7");
        assert_eq!(r.format_version(), Some(4));
    }

    fn read_all_with(text: &[u8], limits: LockLimits) -> Result<Vec<LockPackage<'_>>, LockError> {
        LockReader::new(text, limits).collect()
    }

    #[test]
    fn package_table_capacity() {
        let mut t: PackageTable<'_, 2> = PackageTable::new();
        let err = t.load(LOCK, &LockLimits::DEFAULT).unwrap_err();
        assert_eq!(err.kind, LockErrorKind::TableFull);
        assert_eq!(err.line, 20);
        assert_eq!(t.len(), 2);
        let mut t: PackageTable<'_, 8> = PackageTable::new();
        assert_eq!(t.load(LOCK, &LockLimits::DEFAULT), Ok(3));
        assert_eq!(t.format_version(), Some(4));
        assert_eq!(t.packages()[1].name, b"demo-core");
    }

    #[test]
    fn source_classification() {
        assert_eq!(SourceKind::classify(Some(&b"sparse+https://index.example/"[..])), SourceKind::SparseRegistry);
        assert_eq!(SourceKind::classify(Some(&b"path+file:///x"[..])), SourceKind::Other);
        assert_eq!(SourceKind::classify(None), SourceKind::Local);
    }
}
