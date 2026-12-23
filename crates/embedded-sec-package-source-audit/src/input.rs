//! What the caller hands in, the order of the files, and their form.

use core::fmt;

use crate::finding::{FindingKind, Place, Report, Severity};
use crate::text::{
    contains, is_misleading, is_utf16, split_once, split_word, trim, words, End, Lines,
};

/// Most files in one audit.
pub const MAX_FILES: usize = 128;

/// Longest text that is evaluated, in bytes.
pub const MAX_FILE_LEN: usize = 262_144;

/// The format of a file. The crate does not guess it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Format {
    /// `/etc/opkg.conf` and `/etc/opkg/*.conf`.
    OpkgConf,
    /// One line for each source: `/etc/apt/sources.list` and
    /// `/etc/apt/sources.list.d/*.list`.
    AptList,
    /// Fields and stanzas: `/etc/apt/sources.list.d/*.sources`.
    AptSources,
    /// `/etc/apt/apt.conf` and `/etc/apt/apt.conf.d/*`.
    AptConf,
    /// `/etc/apk/repositories`, and `*.list` in `/etc/apk/repositories.d` and
    /// `/lib/apk/repositories.d`.
    ApkRepositories,
    /// `/etc/apk/config` or `/lib/apk/config`, read since apk-tools 3.
    ApkConfig,
}

/// A package manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    Opkg,
    Apt,
    Apk,
}

impl Format {
    pub(crate) const fn family(self) -> Family {
        match self {
            Self::OpkgConf => Family::Opkg,
            Self::AptList | Self::AptSources | Self::AptConf => Family::Apt,
            Self::ApkRepositories | Self::ApkConfig => Family::Apk,
        }
    }
}

/// A file with its format, name and text.
#[derive(Clone, Copy)]
pub struct ConfigFile<'a> {
    format: Format,
    name: &'a str,
    text: &'a [u8],
}

impl<'a> ConfigFile<'a> {
    /// A file.
    ///
    /// `name` is best the whole path on the device, such as
    /// `/etc/apt/apt.conf.d/50local`. It decides in which order files are read and
    /// whether they are read at all. With an empty name none of this is checked.
    #[must_use]
    pub const fn new(format: Format, name: &'a str, text: &'a [u8]) -> Self {
        Self { format, name, text }
    }

    /// The text without a byte order mark.
    pub(crate) fn body(&self) -> &'a [u8] {
        self.text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(self.text)
    }

    fn base(&self) -> &'a str {
        self.name.rsplit('/').next().unwrap_or(self.name)
    }

    /// Files of lower rank are read first.
    fn rank(&self) -> u8 {
        let base = self.base();
        match self.format {
            // The main file is read last, so it counts.
            Format::AptConf => {
                u8::from(base == "apt.conf" && !self.name.contains("apt.conf.d/"))
            }
            Format::AptList => {
                u8::from(base != "sources.list" || self.name.contains("sources.list.d/"))
            }
            Format::OpkgConf => u8::from(base != "opkg.conf"),
            Format::ApkRepositories if base == "repositories" => 0,
            Format::ApkRepositories | Format::ApkConfig => {
                if self.name.contains("lib/apk/") {
                    2
                } else {
                    1
                }
            }
            Format::AptSources => 0,
        }
    }

    fn key(&self, index: usize) -> Key<'a> {
        Key {
            rank: self.rank(),
            base: self.base(),
            name: self.name,
            index,
        }
    }

    /// What the package manager does with a file of this name.
    fn name_fate(&self) -> NameFate {
        let base = self.base();
        if base.is_empty() {
            return NameFate::Read;
        }
        let is_apt_name = base
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'));
        let is_read = match self.format {
            Format::OpkgConf => base.ends_with(".conf"),
            Format::AptList if base.ends_with(".sources") => return NameFate::OtherFormat,
            Format::AptSources if base.ends_with(".list") => return NameFate::OtherFormat,
            Format::AptList => is_apt_name && base.ends_with(".list"),
            Format::AptSources => is_apt_name && base.ends_with(".sources"),
            Format::AptConf => is_apt_name && (base.ends_with(".conf") || !base.contains('.')),
            Format::ApkRepositories => base == "repositories" || base.ends_with(".list"),
            // Another file can be named in the environment.
            Format::ApkConfig => true,
        };
        if is_read {
            NameFate::Read
        } else {
            NameFate::NotRead
        }
    }

    /// Whether this file is not read because of the other one.
    fn is_replaced_by(&self, other: &ConfigFile<'_>) -> bool {
        self.format == other.format
            && matches!(self.format, Format::ApkRepositories | Format::ApkConfig)
            && self.rank() == 2
            && other.rank() < 2
            && self.base() == other.base()
    }
}

impl fmt::Debug for ConfigFile<'_> {
    /// Shows lengths, not the name or the text.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ConfigFile {{ format: {:?}, name: <{} bytes>, text: <{} bytes> }}",
            self.format,
            self.name.len(),
            self.text.len()
        )
    }
}

enum NameFate {
    Read,
    NotRead,
    OtherFormat,
}

/// Whether the caller gave every file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Coverage {
    /// Files may be missing. Settings that were not seen are then not judged as missing
    /// for certain.
    Partial,
    /// All files of each package manager that is present with at least one file. What
    /// was not seen has its default.
    AllFiles,
}

/// Which opkg the device has. The two differ in how they read switches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OpkgVariant {
    /// Not known, or no opkg. Every switch is judged as in the worse variant.
    Unknown,
    /// The opkg of OpenWrt. A switch counts if it is present, whatever its value is.
    OpenWrt,
    /// The opkg of the Yocto Project. A switch needs the value 1.
    Yocto,
}

/// What the caller knows about the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Setup {
    pub(crate) coverage: Coverage,
    pub(crate) opkg: OpkgVariant,
}

impl Setup {
    /// What is known about the device.
    #[must_use]
    pub const fn new(coverage: Coverage, opkg: OpkgVariant) -> Self {
        Self { coverage, opkg }
    }
}

/// The place of a file in the order. The index makes it unique.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key<'a> {
    rank: u8,
    base: &'a str,
    name: &'a str,
    index: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// To be judged.
    Use,
    /// Not read by the package manager.
    NotRead,
    /// Read, but could not be judged here.
    Lost,
}

/// The files of an audit, and which of them are judged.
pub(crate) struct Files<'f, 'a> {
    files: &'f [ConfigFile<'a>],
    fates: [Fate; MAX_FILES],
}

impl<'f, 'a> Files<'f, 'a> {
    /// Judges the form of every file. `files` must not be longer than [`MAX_FILES`].
    pub(crate) fn new(files: &'f [ConfigFile<'a>], report: &mut Report<'_>) -> Self {
        let mut fates = [Fate::Lost; MAX_FILES];
        for ((index, file), fate) in files.iter().enumerate().zip(&mut fates) {
            report.open(index);
            *fate = judge_name(files, index, file, report)
                .unwrap_or_else(|| judge_form(file, report));
        }
        Self { files, fates }
    }

    pub(crate) fn has(&self, family: Family) -> bool {
        self.files.iter().any(|file| file.format.family() == family)
    }

    /// Whether every file of the family could be judged.
    pub(crate) fn is_whole(&self, family: Family) -> bool {
        !self
            .files
            .iter()
            .zip(&self.fates)
            .any(|(file, fate)| file.format.family() == family && *fate == Fate::Lost)
    }

    /// The files of a format in the order in which they are read, with their index.
    pub(crate) fn sorted(&self, format: Format) -> Sorted<'_, 'a> {
        Sorted {
            files: self.files,
            fates: &self.fates,
            format,
            previous: None,
        }
    }
}

pub(crate) struct Sorted<'f, 'a> {
    files: &'f [ConfigFile<'a>],
    fates: &'f [Fate; MAX_FILES],
    format: Format,
    previous: Option<Key<'a>>,
}

impl<'a> Iterator for Sorted<'_, 'a> {
    type Item = (usize, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let (key, text) = self
            .files
            .iter()
            .zip(self.fates)
            .enumerate()
            .filter(|(_, (file, fate))| file.format == self.format && **fate == Fate::Use)
            .map(|(index, (file, _))| (file.key(index), file.body()))
            .filter(|(key, _)| Some(*key) > self.previous)
            .min_by_key(|(key, _)| *key)?;
        self.previous = Some(key);
        Some((key.index, text))
    }
}

/// `None` if the text has to be judged.
fn judge_name(
    files: &[ConfigFile<'_>],
    index: usize,
    file: &ConfigFile<'_>,
    report: &mut Report<'_>,
) -> Option<Fate> {
    match file.name_fate() {
        NameFate::Read => {}
        NameFate::NotRead => {
            report.add_to_file(Severity::Info, FindingKind::FileNotRead, None);
            return Some(Fate::NotRead);
        }
        NameFate::OtherFormat => {
            report.add_to_file(Severity::High, FindingKind::WrongFormat, None);
            return Some(Fate::Lost);
        }
    }
    let related = |position: Option<usize>| {
        position.map(|file| Place {
            file: Some(file),
            line: None,
        })
    };
    let replacing = files.iter().position(|other| file.is_replaced_by(other));
    if replacing.is_some() {
        report.add_to_file(Severity::Info, FindingKind::FileReplaced, related(replacing));
        return Some(Fate::NotRead);
    }
    let earlier = files.iter().take(index).position(|other| {
        !file.name.is_empty() && other.format == file.format && other.name == file.name
    });
    if earlier.is_some() {
        report.add_to_file(Severity::Low, FindingKind::FileRepeated, related(earlier));
    }
    None
}

fn judge_form(file: &ConfigFile<'_>, report: &mut Report<'_>) -> Fate {
    if file.text.len() > MAX_FILE_LEN {
        report.add_to_file(Severity::High, FindingKind::FileTooLarge, None);
        return Fate::Lost;
    }
    if is_utf16(file.text) {
        report.add_to_file(Severity::High, FindingKind::Utf16, None);
        return Fate::Lost;
    }
    if looks_like(file.body()).is_some_and(|format| format != file.format) {
        report.add_to_file(Severity::High, FindingKind::WrongFormat, None);
        return Fate::Lost;
    }
    let mut has_nul = false;
    let mut has_return = false;
    for line in Lines::new(file.text) {
        if is_misleading(line.bytes) {
            let severity = if trim(line.bytes).starts_with(b"#") {
                Severity::Low
            } else {
                Severity::Medium
            };
            report.add(line.number, severity, FindingKind::MisleadingCharacter);
        }
        match line.end {
            End::Nul if !has_nul => {
                has_nul = true;
                report.add(line.number, Severity::High, FindingKind::NulByte);
            }
            End::Both | End::CarriageReturn if !has_return => {
                has_return = true;
                report.add(line.number, Severity::Medium, FindingKind::CarriageReturn);
            }
            _ => {}
        }
    }
    Fate::Use
}

/// Names of fields that begin a stanza of a `*.sources` file.
const FIRST_FIELDS: [&[u8]; 7] = [
    b"types",
    b"uris",
    b"suites",
    b"components",
    b"enabled",
    b"signed-by",
    b"trusted",
];

/// The format that the first line with content clearly belongs to, if any.
fn looks_like(text: &[u8]) -> Option<Format> {
    let line = Lines::new(text)
        .map(|line| trim(line.bytes))
        .find(|line| !line.is_empty() && !line.starts_with(b"#"))?;
    let (word, rest) = split_word(line);
    match word {
        b"deb" | b"deb-src" => return Some(Format::AptList),
        b"src" | b"src/gz" | b"option" | b"dest" | b"lists_dir" if !rest.is_empty() => {
            return Some(Format::OpkgConf);
        }
        // `arch` with one word is also an option of apk.
        b"arch" if words(rest).count() == 2 => return Some(Format::OpkgConf),
        b"v2" | b"v3" | b"ndx" | b"set" if !rest.is_empty() => {
            return Some(Format::ApkRepositories);
        }
        _ => {}
    }
    let is_path = matches!(word, [b'/', second, ..] if second.is_ascii_alphanumeric());
    let is_url = [&b"http://"[..], b"https://", b"file://", b"@"]
        .iter()
        .any(|start| word.starts_with(start));
    if is_path || is_url {
        return Some(Format::ApkRepositories);
    }
    if let Some((name, value)) = split_once(line, b':') {
        let is_field = FIRST_FIELDS
            .iter()
            .any(|field| name.eq_ignore_ascii_case(field));
        if is_field && !value.starts_with(b":") {
            return Some(Format::AptSources);
        }
    }
    let is_apt_conf = word.starts_with(b"//")
        || word.starts_with(b"/*")
        || contains(word, b"::")
        || line.ends_with(b";")
        || line.ends_with(b"{");
    is_apt_conf.then_some(Format::AptConf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Finding;
    use std::format;
    use std::string::String;
    use std::vec;
    use std::vec::Vec;

    fn order(format: Format, names: &[&str]) -> Vec<usize> {
        let files: Vec<_> = names
            .iter()
            .map(|name| ConfigFile::new(format, name, b""))
            .collect();
        let mut sink = |_: Finding| {};
        let files = Files::new(&files, &mut Report::new(&mut sink));
        files.sorted(format).map(|(index, _)| index).collect()
    }

    #[test]
    fn order_of_files() {
        assert_eq!(
            order(
                Format::AptConf,
                &[
                    "/etc/apt/apt.conf",
                    "/etc/apt/apt.conf.d/90b",
                    "/etc/apt/apt.conf.d/10a",
                    "/etc/apt/apt.conf.d/50c.conf",
                    "/etc/apt/apt.conf.d/50c.bak",
                ]
            ),
            [2, 3, 1, 0]
        );
        assert_eq!(
            order(
                Format::AptList,
                &["sources.list.d/b.list", "sources.list.d/a.list", "sources.list"]
            ),
            [2, 1, 0]
        );
        // The same key twice: both are used.
        assert_eq!(order(Format::OpkgConf, &["", "", "a.conf"]), [0, 1, 2]);
    }

    #[test]
    fn files_of_apk_replace_others() {
        assert_eq!(
            order(
                Format::ApkRepositories,
                &[
                    "/lib/apk/repositories.d/a.list",
                    "/etc/apk/repositories.d/a.list",
                    "/lib/apk/repositories.d/b.list",
                    "/etc/apk/repositories",
                ]
            ),
            [3, 1, 2]
        );
        assert_eq!(
            order(Format::ApkConfig, &["/lib/apk/config", "/etc/apk/config"]),
            [1]
        );
        assert_eq!(order(Format::ApkConfig, &["/lib/apk/config"]), [0]);
    }

    #[test]
    fn first_lines() {
        for (text, expected) in [
            ("# a\n\ndeb http://example.org a b", Some(Format::AptList)),
            ("option check_signature", Some(Format::OpkgConf)),
            ("option", None),
            ("arch all 1", Some(Format::OpkgConf)),
            ("arch x86", None),
            ("https://example.org/a", Some(Format::ApkRepositories)),
            ("/srv/packages", Some(Format::ApkRepositories)),
            ("@edge https://example.org/a", Some(Format::ApkRepositories)),
            ("Types: deb", Some(Format::AptSources)),
            ("types:deb", Some(Format::AptSources)),
            ("Types::A \"b\";", Some(Format::AptConf)),
            ("APT {", Some(Format::AptConf)),
            ("// a", Some(Format::AptConf)),
            ("/* a", Some(Format::AptConf)),
            ("allow-untrusted", None),
            ("", None),
        ] {
            assert_eq!(looks_like(text.as_bytes()), expected, "{text:?}");
        }
    }

    #[test]
    fn debug_shows_lengths() {
        let file = ConfigFile::new(Format::AptList, "a.list", b"deb");
        assert_eq!(
            format!("{file:?}"),
            "ConfigFile { format: AptList, name: <6 bytes>, text: <3 bytes> }"
        );
    }

    #[test]
    fn form() {
        let judge = |format, name, text: &[u8]| {
            let files = [ConfigFile::new(format, name, text)];
            let mut codes: Vec<String> = vec![];
            let mut sink = |finding: Finding| {
                codes.push(format!("{} {}", finding.kind.code(), finding.severity));
            };
            let _ = Files::new(&files, &mut Report::new(&mut sink));
            codes
        };
        let conf = Format::OpkgConf;
        for (text, expected) in [
            (&b"# a\0b\0"[..], "PKG-NUL high"),
            (b"# a\r\n# b\r", "PKG-CR medium"),
            (b"\xEF\xBB\xBF# a", "PKG-MISLEADING-CHAR medium"),
            (b"# \xE2\x80\x8B", "PKG-MISLEADING-CHAR low"),
            (b"#\0 \0a\0", "PKG-UTF16 high"),
            (b"deb http://example.org a b", "PKG-WRONG-FORMAT high"),
        ] {
            assert_eq!(judge(conf, "a.conf", text), [expected]);
        }
        assert_eq!(judge(conf, "a.txt", b"\0"), ["PKG-FILE-NOT-READ info"]);
        assert_eq!(
            judge(Format::AptList, "a.sources", b""),
            ["PKG-WRONG-FORMAT high"]
        );
        let large = vec![b'\n'; MAX_FILE_LEN + 1];
        assert_eq!(judge(conf, "a.conf", &large), ["PKG-FILE-TOO-LARGE high"]);
        assert!(judge(conf, "a.conf", large.get(1..).unwrap()).is_empty());
    }
}
