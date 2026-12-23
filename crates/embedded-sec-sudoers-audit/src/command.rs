//! One command of a rule or of an alias.

use crate::alias::{Item, Kind};
use crate::finding::Place;
use crate::path::{matches, split};
use crate::policy::Program;
use crate::programs::{assess, assess_edit, Invocation, Right};
use crate::text::{Args, Buffer, Cursor, Shape, Word};

/// Why a line cannot be read.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    Syntax,
    /// A command without a slash at its start.
    Relative,
}

#[derive(Clone, Copy)]
pub(crate) enum What<'a> {
    All,
    Alias(&'a [u8]),
    Path(Word<'a>),
    /// `^/usr/bin/…$`
    Regex,
    /// `sudoedit`
    Edit,
    /// `list`: to see the rules of other users.
    List,
}

#[derive(Clone, Copy)]
pub(crate) struct Command<'a> {
    pub(crate) place: Place,
    pub(crate) what: What<'a>,
    pub(crate) args: Args<'a>,
    pub(crate) has_digest: bool,
    is_negated: bool,
}

/// Reads a command. In `Defaults!…` there are no arguments.
pub(crate) fn read<'a>(cursor: &mut Cursor<'a>, has_args: bool) -> Result<Command<'a>, Fault> {
    let has_digest = cursor.digests().ok_or(Fault::Syntax)?;
    let is_negated = cursor.negation();
    cursor.skip_blanks();
    let place = cursor.place();
    let what = match cursor.byte() {
        Some(b'/') => path(cursor.path()),
        Some(b'^') => {
            if !cursor.regex() {
                return Err(Fault::Syntax);
            }
            What::Regex
        }
        Some(b'"' | b'#' | b'%') => return Err(Fault::Syntax),
        _ => name(cursor.word().ok_or(Fault::Syntax)?)?,
    };
    let is_directory = match what {
        What::Path(path) => path.raw().ends_with(b"/"),
        _ => false,
    };
    let args = if has_args && !is_directory && !matches!(what, What::All | What::Alias(_)) {
        cursor.arguments().ok_or(Fault::Syntax)?
    } else {
        Args::ANY
    };
    Ok(Command {
        place,
        what,
        args,
        has_digest,
        is_negated,
    })
}

/// sudo reads every path to a program named `sudoedit` as the built-in command.
fn path(word: Word<'_>) -> What<'_> {
    if word.raw().ends_with(b"/sudoedit") {
        What::Edit
    } else {
        What::Path(word)
    }
}

fn name(word: Word<'_>) -> Result<What<'_>, Fault> {
    if word.is_all() {
        Ok(What::All)
    } else if let Some(name) = word.alias() {
        Ok(What::Alias(name))
    } else if word.is("sudoedit") {
        Ok(What::Edit)
    } else if word.is("list") {
        Ok(What::List)
    } else {
        Err(Fault::Relative)
    }
}

impl Command<'_> {
    /// What it gives to those who may run it.
    pub(crate) fn right(&self, program: Program) -> Right {
        let args = || Buffer::command(self.args.raw);
        let right = match self.what {
            What::All => Right::Everything,
            What::Alias(_) | What::List => Right::Nothing,
            What::Regex => Right::NotJudged,
            What::Path(word) => assess(&Invocation {
                path: Buffer::command(word.raw()),
                args: args(),
                shape: self.args.shape,
            }),
            What::Edit => assess_edit(
                &Invocation {
                    path: Buffer::new(),
                    args: args(),
                    shape: self.args.shape,
                },
                program,
            ),
        };
        // Only a program with this checksum runs.
        if self.has_digest
            && matches!(
                right,
                Right::Everything | Right::Directory | Right::Writable
            )
        {
            return Right::Review("checksum");
        }
        right
    }

    /// Whether this one can allow what the other one refuses.
    pub(crate) fn can_allow(&self, refused: &Command<'_>) -> bool {
        let is_same_args = self.args.raw == refused.args.raw;
        if self.args.shape == Shape::Fixed && !is_same_args {
            return false;
        }
        match (self.what, refused.what) {
            // What a regular expression fits is not known.
            (What::All | What::Regex, _)
            | (What::Path(_), What::Regex)
            | (What::Edit, What::Edit) => true,
            (What::Path(own), What::Path(other)) => {
                let own = Buffer::command(own.raw());
                let other = Buffer::command(other.raw());
                let (own, other) = (own.text(), other.text());
                let is_in_directory = own.ends_with(b"/") && split(other).0 == own;
                is_in_directory || matches(own, other) || matches(other, own)
            }
            _ => false,
        }
    }
}

impl<'a> Item<'a> for Command<'a> {
    fn read(cursor: &mut Cursor<'a>, _: Kind) -> Option<Self> {
        read(cursor, true).ok()
    }

    fn alias(&self) -> Option<&'a [u8]> {
        match self.what {
            What::Alias(name) => Some(name),
            _ => None,
        }
    }

    fn is_negated(&self) -> bool {
        self.is_negated
    }

    fn negate(&mut self) {
        self.is_negated = !self.is_negated;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command(text: &str) -> Result<Command<'_>, Fault> {
        read(&mut Cursor::new(0, text.as_bytes()), true)
    }

    fn right(text: &str) -> Option<Right> {
        command(text).ok().map(|c| c.right(Program::SudoRs))
    }

    #[test]
    fn commands() {
        assert!(right("ALL") == Some(Right::Everything));
        assert!(right("sha256:AbC= ALL") == Some(Right::Review("checksum")));
        assert!(right("/usr/bin/ , x") == Some(Right::Directory));
        assert!(right("/opt/sudoedit /etc/motd") == Some(Right::Review("sudoedit")));
        assert!(right("sudoedit") == Some(Right::Edit));
        assert!(right("^/usr/bin/a$ b") == Some(Right::NotJudged));
        assert!(right("/usr/bin/vi") == Some(Right::Program("vi")));
        assert!(right("list") == Some(Right::Nothing));
        assert!(command("!!!ALL").is_ok_and(|c| c.is_negated));
        for (text, fault) in [
            ("vi", Fault::Relative),
            ("", Fault::Syntax),
            ("(root) ALL", Fault::Syntax),
            ("\"/bin/a\"", Fault::Syntax),
            ("^/bin/a", Fault::Syntax),
            ("/bin/a b\\c", Fault::Syntax),
        ] {
            assert!(command(text).err() == Some(fault), "{text}");
        }
    }

    #[test]
    fn what_a_later_rule_allows() {
        let can = |own: &str, refused: &str| match (command(own), command(refused)) {
            (Ok(own), Ok(refused)) => own.can_allow(&refused),
            _ => panic!("{own} {refused}"),
        };
        assert!(can("ALL", "/bin/su") && can("/bin/", "/bin/su") && can("/bin/s*", "/bin/su"));
        assert!(can("/bin/su", "/bin/su bob") && can("/bin/su bob", "/bin/su bob"));
        assert!(!can("/bin/su bob", "/bin/su") && !can("/bin/id", "/bin/su"));
        assert!(!can("/bin/", "/usr/bin/su") && !can("/bin/su", "ALL"));
        assert!(can("/bin/su", "^/bin/s.$") && can("^/bin/s.$", "/bin/id"));
    }
}
