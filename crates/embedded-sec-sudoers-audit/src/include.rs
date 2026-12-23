//! Goes through the texts in the order in which sudo reads them.

use crate::finding::Severity::{High, Info, Low, Medium};
use crate::finding::{Finding, FindingKind, Place, Report};
use crate::judge::Tallies;
use crate::path::{is_writable, split};
use crate::policy::{File, Policy, Version};
use crate::text::{is_utf16, Buffer, Cursor, Word};

/// More texts than this are reported and not read.
const MAX_FILES: usize = 64;
/// Includes inside each other.
const DEPTH: usize = 16;

/// Receives every line that is no comment and no include.
pub(crate) trait Visitor<'a> {
    fn statement(&mut self, cursor: &mut Cursor<'a>);
}

/// For the second time through the texts.
pub(crate) struct Silent;

impl Report for Silent {
    fn add(&mut self, _: Finding) {}
}

/// The path of an include. A relative one starts where the including file lies.
#[derive(Clone, Copy)]
struct Target<'a> {
    base: &'a [u8],
    word: Word<'a>,
}

impl<'a> Target<'a> {
    fn bytes(self) -> impl Iterator<Item = u8> + 'a {
        self.base.iter().copied().chain(self.word.bytes())
    }

    /// Whether this is the directory in which the file lies.
    fn holds(self, file: &str) -> bool {
        let (directory, name) = split(file.as_bytes());
        let short = directory.strip_suffix(b"/").unwrap_or(directory);
        !name.is_empty()
            && !directory.is_empty()
            && (self.bytes().eq(directory.iter().copied())
                || self.bytes().eq(short.iter().copied()))
    }

    /// Whether sudo puts the name of the host in. `%h` is only compared as it stands.
    fn has_host_name(self) -> bool {
        self.word
            .bytes()
            .zip(self.word.bytes().skip(1))
            .any(|pair| pair == (b'%', b'h'))
    }
}

#[derive(Clone, Copy)]
enum Frame<'a> {
    Text(Cursor<'a>),
    /// With the line of the include and the file that was read last.
    Directory(Target<'a>, Place, Option<(&'a str, usize)>),
}

impl Frame<'_> {
    fn is_text(&self, index: usize) -> bool {
        matches!(self, Self::Text(cursor) if cursor.place().file == index)
    }
}

/// What follows a line, with the line of the include.
enum Next<'a> {
    Nothing,
    Open(usize, Place),
    Enter(Target<'a>, Place),
}

struct Walk<'a, 'r> {
    files: &'a [File<'a>],
    policy: &'r Policy<'r>,
    report: &'r mut dyn Report,
    tallies: &'r mut Tallies,
    /// One bit for each text.
    visited: u64,
    skipped: u64,
    statements: usize,
}

/// Files in a directory that sudo leaves out.
fn is_left_out(file: &str) -> bool {
    let (_, name) = split(file.as_bytes());
    name.contains(&b'.') || name.ends_with(b"~")
}

const fn bit(index: usize) -> u64 {
    // `index` is below `MAX_FILES`.
    1 << (index % MAX_FILES)
}

/// Reads all texts, the first one first, and returns the number of statements.
pub(crate) fn walk<'a>(
    files: &'a [File<'a>],
    policy: &Policy<'_>,
    visitor: &mut dyn Visitor<'a>,
    report: &mut dyn Report,
    tallies: &mut Tallies,
) -> usize {
    let mut walk = Walk {
        files: files.get(..MAX_FILES).unwrap_or(files),
        policy,
        report,
        tallies,
        visited: 0,
        skipped: 0,
        statements: 0,
    };
    for index in 0..walk.files.len() {
        let place = Place {
            file: index,
            line: 1,
        };
        if walk.visited & bit(index) != 0 {
            continue;
        }
        if walk.skipped & bit(index) != 0 {
            walk.report
                .add(Finding::new(Medium, FindingKind::FileSkipped).at(place));
            continue;
        }
        if index > 0 {
            walk.report
                .add(Finding::new(Medium, FindingKind::FileNotIncluded).at(place));
        }
        walk.read(index, visitor);
    }
    if files.len() > MAX_FILES {
        walk.tallies.limit.add(Place {
            file: MAX_FILES,
            line: 1,
        });
    }
    walk.statements
}

impl<'a> Walk<'a, '_> {
    fn read(&mut self, index: usize, visitor: &mut dyn Visitor<'a>) {
        let mut frames: [Option<Frame<'a>>; DEPTH] = [None; DEPTH];
        let mut depth = 0;
        let start = Place {
            file: index,
            line: 1,
        };
        let mut next = Next::Open(index, start);
        loop {
            let entered = match next {
                Next::Nothing => None,
                Next::Enter(target, place) => Some((Frame::Directory(target, place, None), place)),
                Next::Open(file, place) => {
                    // A text that includes itself is an error for sudo.
                    if frames.iter().take(depth).flatten().any(|f| f.is_text(file)) {
                        self.tallies.syntax.add(place);
                    } else if self.visited & bit(file) != 0 {
                        // Its settings would count again here. It is not read again.
                        self.tallies.limit.add(place);
                    }
                    self.open(file).map(|frame| (frame, place))
                }
            };
            if let Some((frame, place)) = entered {
                match frames.get_mut(depth) {
                    Some(slot) => {
                        *slot = Some(frame);
                        depth += 1;
                    }
                    None => self.tallies.limit.add(place),
                }
            }
            let Some(top) = depth.checked_sub(1) else {
                return;
            };
            next = match frames.get_mut(top) {
                Some(Some(Frame::Text(cursor))) if cursor.left() > 0 => self.line(cursor, visitor),
                Some(Some(Frame::Directory(target, place, last))) => {
                    match self.following(*target, *last) {
                        Some((name, file)) => {
                            *last = Some((name, file));
                            Next::Open(file, *place)
                        }
                        None => {
                            depth = top;
                            Next::Nothing
                        }
                    }
                }
                _ => {
                    depth = top;
                    Next::Nothing
                }
            };
        }
    }

    /// `None` if the text was read already, or cannot be read.
    fn open(&mut self, index: usize) -> Option<Frame<'a>> {
        let file = self.files.get(index)?;
        if self.visited & bit(index) != 0 {
            return None;
        }
        self.visited |= bit(index);
        if is_utf16(file.text) {
            return None;
        }
        Some(Frame::Text(Cursor::new(index, file.text)))
    }

    /// The next file of a directory, in the order of the names.
    fn following(
        &self,
        target: Target<'a>,
        last: Option<(&'a str, usize)>,
    ) -> Option<(&'a str, usize)> {
        self.files
            .iter()
            .enumerate()
            .map(|(index, file)| (file.name, index))
            .filter(|&(name, _)| target.holds(name) && !is_left_out(name))
            .filter(|&file| Some(file) > last)
            .min()
    }

    fn line(&mut self, cursor: &mut Cursor<'a>, visitor: &mut dyn Visitor<'a>) -> Next<'a> {
        let mut next = Next::Nothing;
        let place = cursor.place();
        match cursor.hash_include() {
            Ok(Some(is_directory)) => next = self.include(cursor, is_directory, place),
            Err(()) => self.comment(place),
            Ok(None) => {
                cursor.skip_blanks();
                let place = cursor.place();
                let mut comment = *cursor;
                if let Some(is_directory) = cursor.at_include() {
                    if self
                        .policy
                        .program
                        .may_lack(Some(Version::new(1, 9, 1, 0)), true)
                    {
                        self.tallies.not_supported.add(place);
                    }
                    next = self.include(cursor, is_directory, place);
                } else if !matches!(comment.hash_include(), Ok(None)) {
                    self.comment(place);
                } else if !cursor.is_end() {
                    self.statements = self.statements.saturating_add(1);
                    visitor.statement(cursor);
                }
            }
        }
        cursor.skip_line();
        next
    }

    fn comment(&mut self, place: Place) {
        self.report
            .add(Finding::new(Medium, FindingKind::IncludeComment).at(place));
    }

    fn include(&mut self, cursor: &mut Cursor<'a>, is_directory: bool, place: Place) -> Next<'a> {
        let Some(word) = cursor.include_path() else {
            self.tallies.syntax.add(place);
            return Next::Nothing;
        };
        if !cursor.is_end() {
            self.tallies.syntax.add(place);
        }
        let base = match self.files.get(place.file) {
            Some(file) if !word.starts_with(b'/') => split(file.name.as_bytes()).0,
            _ => &[],
        };
        let target = Target { base, word };
        if is_writable(Buffer::literal(target.bytes()).text()) {
            self.report
                .add(Finding::new(High, FindingKind::FileWritable).at(place));
        }
        let has_all = self.policy.has_all_files;
        if is_directory {
            let mut is_seen = false;
            for (index, file) in self.files.iter().enumerate() {
                if target.holds(file.name) {
                    is_seen = true;
                    if is_left_out(file.name) {
                        self.skipped |= bit(index);
                    }
                }
            }
            if !has_all || !is_seen && target.has_host_name() {
                let (severity, kind) = if is_seen {
                    (Low, FindingKind::IncludePartial)
                } else {
                    (High, FindingKind::IncludeNotSeen)
                };
                self.report.add(Finding::new(severity, kind).at(place));
            }
            return Next::Enter(target, place);
        }
        let found = self
            .files
            .iter()
            .position(|file| target.bytes().eq(file.name.bytes()));
        match found {
            Some(index) => Next::Open(index, place),
            None => {
                let is_known = has_all && !target.has_host_name();
                let severity = if is_known { Info } else { High };
                self.report
                    .add(Finding::new(severity, FindingKind::IncludeNotSeen).at(place));
                Next::Nothing
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Findings;
    use crate::policy::Program;
    use std::format;
    use std::string::String;
    use std::vec::Vec;

    /// Places of the statements, in the order in which they are read.
    #[derive(Default)]
    struct Places(Vec<(usize, u32)>);

    impl<'a> Visitor<'a> for Places {
        fn statement(&mut self, cursor: &mut Cursor<'a>) {
            self.0.push((cursor.place().file, cursor.place().line));
        }
    }

    fn places(files: &[(&str, &str)]) -> (Vec<(usize, u32)>, Findings<16>, Tallies) {
        let files: Vec<File<'_>> = files
            .iter()
            .map(|(name, text)| File::new(name, text.as_bytes()))
            .collect();
        let mut places = Places::default();
        let mut findings = Findings::new();
        let mut tallies = Tallies::new();
        let policy = Policy::new(Program::SudoRs).with_all_files();
        let count = walk(&files, &policy, &mut places, &mut findings, &mut tallies);
        assert_eq!(count, places.0.len());
        (places.0, findings, tallies)
    }

    #[test]
    fn order() {
        let (read, findings, _) = places(&[
            ("/etc/sudoers", "a\n@include one\nb\n#includedir /etc/d\nc"),
            ("/etc/d/20", "d"),
            ("/etc/d/10", "\n e\n"),
            ("/etc/d/x.conf", "f"),
            ("/etc/one", "g\n@include /etc/sudoers\nh"),
            ("/etc/d/deep/1", "i"),
        ]);
        assert_eq!(
            read,
            [(0, 1), (4, 1), (4, 3), (0, 3), (2, 2), (1, 1), (0, 5), (5, 1)]
        );
        assert_eq!(findings.contains(FindingKind::FileSkipped), Some(true));
        assert_eq!(findings.contains(FindingKind::FileNotIncluded), Some(true));
        assert_eq!(findings.len(), 2);
    }

    #[test]
    fn depth_and_number() {
        let names: Vec<String> = (0..70).map(|n| format!("/a/{n}")).collect();
        let texts: Vec<String> = (1..71).map(|n| format!("x\n@include {n}\n")).collect();
        let files: Vec<(&str, &str)> = names
            .iter()
            .zip(&texts)
            .map(|(name, text)| (name.as_str(), text.as_str()))
            .collect();
        let (read, _, _) = places(&files[..DEPTH]);
        assert_eq!(read.len(), DEPTH);
        let (read, findings, _) = places(&files);
        // Every 17th text is not read, the one behind it is read as not included.
        assert_eq!(read.len(), MAX_FILES - 3);
        assert_eq!(findings.contains(FindingKind::FileNotIncluded), Some(true));
    }
}
