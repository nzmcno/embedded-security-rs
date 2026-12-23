//! Entries and their options.

use crate::text::{body, fields, Text};

/// What a line contains.
pub(crate) enum Content<'a> {
    Blank,
    Comment,
    /// Fewer than three fields, or a mount point that is no absolute path.
    Malformed,
    Entry(Entry<'a>),
}

/// One file system or swap area.
#[derive(Clone, Copy)]
pub(crate) struct Entry<'a> {
    pub source: Text<'a>,
    pub target: Text<'a>,
    /// The file system type as written.
    pub kind: Text<'a>,
    pub options: Options<'a>,
    pub has_options: bool,
    /// The fifth or sixth field is no number, or there are more fields.
    pub has_extra_text: bool,
}

impl Entry<'_> {
    pub fn is_swap(&self) -> bool {
        self.kind.is("swap")
    }

    /// Fields whose escapes matter.
    pub fn has_unusual_escape(&self) -> bool {
        [self.source, self.target, self.kind, self.options.text]
            .iter()
            .any(|field| field.has_unusual_escape())
    }
}

/// Reads one line.
pub(crate) fn read(raw: &[u8]) -> Content<'_> {
    let mut fields = fields(body(raw));
    let Some(source) = fields.next() else {
        return Content::Blank;
    };
    if source.starts_raw_with(b'#') {
        return Content::Comment;
    }
    let (Some(target), Some(kind)) = (fields.next(), fields.next()) else {
        return Content::Malformed;
    };
    let options = fields.next();
    let mut has_extra_text = false;
    for (position, field) in fields.enumerate() {
        has_extra_text |= position > 1 || !field.is_all(|byte| byte.is_ascii_digit());
    }
    let entry = Entry {
        source,
        target,
        kind,
        options: Options {
            text: options.unwrap_or(Text::new(&[])),
        },
        has_options: options.is_some(),
        has_extra_text,
    };
    if entry.is_swap() || target.starts_with("/") {
        Content::Entry(entry)
    } else {
        Content::Malformed
    }
}

/// One option.
#[derive(Clone, Copy)]
pub(crate) struct Opt<'a> {
    pub name: Text<'a>,
    /// What follows the first `=`.
    pub value: Option<Text<'a>>,
}

impl<'a> Opt<'a> {
    fn read(text: Text<'a>) -> Self {
        let (name, value) = text.split_once(b'=');
        Self { name, value }
    }

    /// The value, empty if there is none.
    pub fn text(&self) -> Text<'a> {
        self.value.unwrap_or(Text::new(&[]))
    }

    pub fn has_text(&self) -> bool {
        self.value.is_some_and(|value| !value.is_empty())
    }
}

/// How commas are used in the options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Commas {
    /// Only between options.
    Plain,
    /// Also inside quotation marks, which `mount(8)` describes.
    Quoted,
    /// A quotation mark is open, or a backslash precedes a comma.
    Unclear,
}

/// The fourth field.
#[derive(Clone, Copy)]
pub(crate) struct Options<'a> {
    text: Text<'a>,
}

impl<'a> Options<'a> {
    #[cfg(test)]
    pub const fn new(text: &'a [u8]) -> Self {
        Self {
            text: Text::new(text),
        }
    }

    pub fn iter(self) -> impl Iterator<Item = Opt<'a>> + 'a {
        self.text
            .split(b',', true)
            .filter(|option| !option.is_empty())
            .map(Opt::read)
    }

    /// The last option with one of these names, which is the one that counts.
    pub fn last(self, names: &[&str]) -> Option<Opt<'a>> {
        self.iter()
            .filter(|option| option.name.is_any(names))
            .last()
    }

    pub fn has(self, names: &[&str]) -> bool {
        self.iter().any(|option| option.name.is_any(names))
    }

    pub fn commas(self) -> Commas {
        let mut is_quoted = false;
        let mut has_quoted_comma = false;
        let mut previous = 0_u8;
        for byte in self.text.bytes() {
            match byte {
                b'"' => is_quoted = !is_quoted,
                b',' if previous == b'\\' => return Commas::Unclear,
                b',' if is_quoted => has_quoted_comma = true,
                _ => {}
            }
            previous = byte;
        }
        if is_quoted {
            Commas::Unclear
        } else if has_quoted_comma {
            Commas::Quoted
        } else {
            Commas::Plain
        }
    }
}

/// State of a switch such as `suid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Flag {
    /// Not in the options.
    #[default]
    Unset,
    /// `suid`, `dev`, `exec` or `rw`.
    On,
    /// `nosuid`, `nodev`, `noexec` or `ro`.
    Off,
    /// Off through `user`, `users`, `owner` or `group`.
    ImpliedOff,
}

impl Flag {
    pub const fn is_off(self) -> bool {
        matches!(self, Self::Off | Self::ImpliedOff)
    }
}

/// The switches after all options, read from left to right.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Flags {
    pub suid: Flag,
    pub dev: Flag,
    pub exec: Flag,
    pub write: Flag,
    /// Ordinary users may mount this.
    pub is_user_mount: bool,
    /// Protections that a later option switched off.
    pub cancelled: u32,
    /// `defaults` follows a protection.
    pub has_late_defaults: bool,
    /// Switches with a value that is not described.
    pub unclear: u32,
}

impl Flags {
    /// `knows_values` says whether the reader knows values such as `ro=vfs` and
    /// `nosuid=recursive`. Without it, a switch with a value counts as unclear.
    pub fn read(options: Options<'_>, knows_values: bool) -> Self {
        let mut flags = Self::default();
        for option in options.iter() {
            flags.apply(&option, knows_values);
        }
        flags
    }

    /// Keeps a protection only if `other` has it as well.
    pub fn weaken(&mut self, other: Self) {
        for (flag, state) in [
            (&mut self.suid, other.suid),
            (&mut self.dev, other.dev),
            (&mut self.exec, other.exec),
            (&mut self.write, other.write),
        ] {
            if flag.is_off() && state != Flag::Off {
                *flag = state;
            }
        }
    }

    fn apply(&mut self, option: &Opt<'_>, knows_values: bool) {
        let name = option.name;
        let (flag, state) = if name.is("suid") {
            (&mut self.suid, Flag::On)
        } else if name.is("nosuid") {
            (&mut self.suid, Flag::Off)
        } else if name.is("dev") {
            (&mut self.dev, Flag::On)
        } else if name.is("nodev") {
            (&mut self.dev, Flag::Off)
        } else if name.is("exec") {
            (&mut self.exec, Flag::On)
        } else if name.is("noexec") {
            (&mut self.exec, Flag::Off)
        } else if name.is("rw") {
            (&mut self.write, Flag::On)
        } else if name.is("ro") {
            (&mut self.write, Flag::Off)
        } else {
            self.apply_other(option);
            return;
        };
        // Only `ro` and `rw` have a layer.
        let has_layer = name.is_any(&["ro", "rw"]);
        let is_clear = option.value.map_or(true, |value| {
            knows_values
                && (value.is("recursive") || (has_layer && value.is_any(&["vfs", "fs"])))
        });
        if !is_clear {
            self.unclear = self.unclear.saturating_add(1);
            return;
        }
        if state == Flag::On && flag.is_off() {
            self.cancelled = self.cancelled.saturating_add(1);
        }
        *flag = state;
    }

    fn apply_other(&mut self, option: &Opt<'_>) {
        // `user=NAME` is for mount helpers and permits nothing.
        if option.value.is_some() {
            return;
        }
        let name = option.name;
        if name.is_any(&["user", "users", "owner", "group"]) {
            self.is_user_mount = true;
            let implies_noexec = name.is_any(&["user", "users"]);
            for (flag, is_implied) in [
                (&mut self.suid, true),
                (&mut self.dev, true),
                (&mut self.exec, implies_noexec),
            ] {
                if is_implied && *flag != Flag::Off {
                    *flag = Flag::ImpliedOff;
                }
            }
        } else if name.is("nouser") {
            self.is_user_mount = false;
            // Whether the implied protections stay is not described.
            for flag in [&mut self.suid, &mut self.dev, &mut self.exec] {
                if *flag == Flag::ImpliedOff {
                    *flag = Flag::Unset;
                }
            }
        } else if name.is("defaults") {
            self.has_late_defaults |= [self.suid, self.dev, self.exec, self.write]
                .iter()
                .any(|flag| flag.is_off());
        }
    }
}

/// Whether an option holds a password or key, or names a file with one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Secret {
    /// The value is a secret.
    Value,
    /// The value is a file name.
    File,
}

/// Judges an option by its name, in any letter case.
pub(crate) fn secret(name: Text<'_>) -> Option<Secret> {
    let is = |names: &[&str]| names.iter().any(|text| name.is_ignoring_case(text));
    if name.is("password_stdin") {
        return None;
    }
    if is(&["credentials", "cred", "secretfile"]) {
        return Some(Secret::File);
    }
    let has_word =
        name.contains_ignoring_case("passw") || name.contains_ignoring_case("passphrase");
    if has_word && name.contains_ignoring_case("file") {
        Some(Secret::File)
    } else if has_word || is(&["pass", "pass2", "secret"]) {
        Some(Secret::Value)
    } else {
        None
    }
}

/// Whether a source has the form `user:password@host`, with or without a scheme.
pub(crate) fn has_password_in_source(source: Text<'_>) -> bool {
    // The host part may follow `//`, `scheme://` or `program#`, and ends at the next
    // slash. One slash alone starts a path.
    let mut slashes = 0_u32;
    let mut is_start = true;
    let mut has_colon = false;
    let mut has_text_after_colon = false;
    for byte in source.bytes() {
        if byte == b'/' {
            if slashes == 0 && !is_start && (!has_colon || has_text_after_colon) {
                return false;
            }
            slashes = slashes.saturating_add(1);
            has_colon = false;
            continue;
        }
        if slashes == 1 {
            return false;
        }
        slashes = 0;
        is_start = byte == b'#' && !has_colon;
        match byte {
            b':' if !has_colon => has_colon = true,
            b'@' => return has_text_after_colon,
            _ => has_text_after_colon |= has_colon,
        }
    }
    false
}

/// Whether a comment or an unreadable line contains something like
/// `password=TEXT`, or a source with `//` and a password.
pub(crate) fn mentions_secret(raw: &[u8]) -> bool {
    fields(body(raw)).any(|field| {
        (field.contains_ignoring_case("//") && has_password_in_source(field))
            || Options { text: field }
                .iter()
                .any(|option| secret(option.name) == Some(Secret::Value) && option.has_text())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags(options: &str) -> Flags {
        Flags::read(Options::new(options.as_bytes()), true)
    }

    fn entry(line: &str) -> Entry<'_> {
        match read(line.as_bytes()) {
            Content::Entry(entry) => entry,
            _ => panic!("no entry"),
        }
    }

    #[test]
    fn lines() {
        assert!(matches!(read(b" \t"), Content::Blank));
        assert!(matches!(read(b""), Content::Blank));
        assert!(matches!(read(b"  # x"), Content::Comment));
        assert!(matches!(read(b"#x /a ext4 ro"), Content::Comment));
        for malformed in ["a", "a /b", "a b ext4 ro", "a none ext4"] {
            assert!(matches!(read(malformed.as_bytes()), Content::Malformed));
        }
        assert!(entry("a none swap").is_swap());
    }

    #[test]
    fn fields_of_an_entry() {
        let full = entry("a\t/b  ext4 ro 0 1\r");
        assert!(full.source.is("a") && full.target.is("/b") && full.kind.is("ext4"));
        assert!(full.has_options && !full.has_extra_text);
        assert!(!entry("a /b ext4").has_options);
        for line in ["a /b ext4 ro x", "a /b ext4 ro 0 1 2", "a /b ext4 ro, nosuid"] {
            assert!(entry(line).has_extra_text, "{line}");
        }
        assert!(entry("a /\\142 ext4").has_unusual_escape());
        assert!(!entry("a /b\\040c ext4").has_unusual_escape());
    }

    #[test]
    fn options() {
        let options = Options::new(b"a=1,,b,a=2");
        assert_eq!(options.iter().count(), 3);
        assert!(options.last(&["a"]).is_some_and(|a| a.text().is("2")));
        assert!(options.has(&["b"]) && !options.has(&["c"]));
        assert!(!Options::new(b"a=").iter().any(|a| a.has_text()));
    }

    #[test]
    fn commas() {
        for (options, commas) in [
            ("a,b", Commas::Plain),
            ("a=\"b\"", Commas::Plain),
            ("a=\"b,c\"", Commas::Quoted),
            ("a=\"b,c", Commas::Unclear),
            ("a\\,b", Commas::Unclear),
        ] {
            assert_eq!(Options::new(options.as_bytes()).commas(), commas);
        }
    }

    #[test]
    fn the_last_switch_counts() {
        assert_eq!(flags("nosuid").suid, Flag::Off);
        assert_eq!(flags("suid,nosuid").suid, Flag::Off);
        assert_eq!(flags("suid,nosuid").cancelled, 0);
        let cancelled = flags("nosuid,ro,suid,rw");
        assert_eq!((cancelled.suid, cancelled.write), (Flag::On, Flag::On));
        assert_eq!(cancelled.cancelled, 2);
        assert_eq!(flags("ro=vfs").write, Flag::Off);
        assert_eq!((flags("ro=x").write, flags("ro=x").unclear), (Flag::Unset, 1));
        assert_eq!(flags("nosuid=recursive").suid, Flag::Off);
        assert_eq!((flags("nosuid=vfs").suid, flags("nosuid=vfs").unclear), (Flag::Unset, 1));
        // The case of letters counts.
        assert_eq!(flags("NOSUID"), Flags::default());
    }

    #[test]
    fn values_of_switches_need_a_reader_that_knows_them() {
        let old = Flags::read(Options::new(b"ro=vfs,nosuid=recursive,nodev"), false);
        assert_eq!((old.write, old.suid, old.dev), (Flag::Unset, Flag::Unset, Flag::Off));
        assert_eq!(old.unclear, 2);
    }

    #[test]
    fn the_weaker_of_two_counts() {
        let mut first = flags("nosuid,nodev,user,ro");
        first.weaken(flags("nosuid,dev,rw"));
        assert_eq!((first.suid, first.dev), (Flag::Off, Flag::On));
        assert_eq!((first.exec, first.write), (Flag::Unset, Flag::On));
        let mut open = flags("suid");
        open.weaken(flags("nosuid"));
        assert_eq!(open.suid, Flag::On);
    }

    #[test]
    fn users_who_may_mount() {
        let user = flags("user");
        assert!(user.is_user_mount);
        assert_eq!([user.suid, user.dev, user.exec], [Flag::ImpliedOff; 3]);
        assert_eq!(flags("owner").exec, Flag::Unset);
        assert_eq!(flags("user,suid").suid, Flag::On);
        assert_eq!(flags("suid,user").suid, Flag::ImpliedOff);
        assert_eq!(flags("nosuid,user").suid, Flag::Off);
        assert_eq!(flags("user=example"), Flags::default());
        assert_eq!(flags("user,nouser"), Flags::default());
    }

    #[test]
    fn late_defaults() {
        assert!(flags("nosuid,defaults").has_late_defaults);
        assert!(!flags("defaults,nosuid").has_late_defaults);
    }

    #[test]
    fn secrets() {
        for name in ["password", "PASS", "pass2", "password2", "secret", "passphrase_passwd"] {
            assert_eq!(secret(Text::new(name.as_bytes())), Some(Secret::Value));
        }
        for name in ["credentials", "cred", "secretfile", "passwd_file"] {
            assert_eq!(secret(Text::new(name.as_bytes())), Some(Secret::File));
        }
        for name in ["passno", "password_stdin", "username", "compass"] {
            assert_eq!(secret(Text::new(name.as_bytes())), None);
        }
    }

    #[test]
    fn passwords_in_sources() {
        for source in [
            "//name:example@192.0.2.1/share",
            "https://name:example@files.example/",
            "sshfs#name:example@files.example:",
            "name:example@files.example:/a",
        ] {
            assert!(has_password_in_source(Text::new(source.as_bytes())), "{source}");
        }
        for source in [
            "/dev/sda1",
            "192.0.2.1:/a@b",
            "192.0.2.1:/a:b@c",
            "/a:b@c",
            "[2001:db8::1]:/a",
            "name@files.example:/a",
            "//192.0.2.1/share",
            "https://files.example/a:b@c",
            "UUID=0-0",
            "",
        ] {
            assert!(!has_password_in_source(Text::new(source.as_bytes())), "{source}");
        }
    }

    #[test]
    fn secrets_in_comments() {
        assert!(mentions_secret(b"#//192.0.2.1/a /b cifs username=x,password=y 0 0"));
        assert!(mentions_secret(b"# password=y"));
        assert!(mentions_secret(b"#//name:example@192.0.2.1/a /b cifs"));
        assert!(!mentions_secret(b"# contact:name@files.example"));
        assert!(!mentions_secret(b"# the password= option is not used"));
        assert!(!mentions_secret(b"# see credentials=/etc/example"));
        assert!(!mentions_secret(b""));
    }
}
