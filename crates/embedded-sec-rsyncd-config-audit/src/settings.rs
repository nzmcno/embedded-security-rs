//! Documented settings, and the ones that are judged.

use crate::policy::Version;
use crate::text::Text;

macro_rules! keys {
    ($($key:ident $name:literal $kind:ident;)*) => {
        /// A setting that this crate judges.
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub(crate) enum Key {
            $($key,)*
        }

        impl Key {
            const ALL: &'static [Self] = &[$(Self::$key,)*];
            const COUNT: usize = Self::ALL.len();

            /// The documented name.
            pub(crate) const fn name(self) -> &'static str {
                match self {
                    $(Self::$key => $name,)*
                }
            }

            pub(crate) const fn kind(self) -> Kind {
                match self {
                    $(Self::$key => Kind::$kind,)*
                }
            }
        }
    };
}

/// Form of a value.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Flag,
    Number,
    Text,
    Path,
    Users,
    Hosts,
    Digest,
    Modes,
    /// Names or patterns with blanks between them.
    Words,
    Command,
}

keys! {
    Address "address" Text;
    AuthDigest "auth digest" Digest;
    AuthUsers "auth users" Users;
    EarlyExec "early exec" Command;
    Exclude "exclude" Words;
    ExcludeFrom "exclude from" Words;
    Filter "filter" Words;
    Gid "gid" Text;
    HostsAllow "hosts allow" Hosts;
    HostsDeny "hosts deny" Hosts;
    IncomingChmod "incoming chmod" Modes;
    InsecureLinks "insecure links" Flag;
    List "list" Flag;
    MaxConnections "max connections" Number;
    MungeSymlinks "munge symlinks" Flag;
    NameConverter "name converter" Command;
    Path "path" Path;
    PostXferExec "post-xfer exec" Command;
    PreXferExec "pre-xfer exec" Command;
    ProxyProtocol "proxy protocol" Flag;
    ProxyProtocolHosts "proxy protocol hosts" Hosts;
    ReadOnly "read only" Flag;
    RefuseOptions "refuse options" Words;
    SecretsFile "secrets file" Path;
    StrictModes "strict modes" Flag;
    TransferLogging "transfer logging" Flag;
    Uid "uid" Text;
    UseChroot "use chroot" Flag;
    WriteOnly "write only" Flag;
}

/// First version with a setting.
#[derive(Clone, Copy)]
enum Since {
    /// In all versions from 3.0.0 on.
    Always,
    Version(u8, u8, u8),
    /// 3.2.8 and later ones of that line, and 3.5.0 and later.
    Hardened,
}

/// A documented setting.
pub(crate) struct Known {
    pub(crate) name: &'static str,
    /// Counts for the whole daemon and cannot stand in a module.
    pub(crate) is_global: bool,
    since: Since,
    /// `None` if the setting is not judged.
    pub(crate) key: Option<Key>,
}

impl Known {
    pub(crate) const fn exists_in(&self, version: Version) -> bool {
        match self.since {
            Since::Always => true,
            Since::Version(major, minor, patch) => !version.is_before(major, minor, patch),
            Since::Hardened => version.is_hardened(),
        }
    }
}

const fn judged(key: Key, since: Since) -> Known {
    Known {
        name: key.name(),
        is_global: matches!(
            key,
            Key::Address | Key::ProxyProtocol | Key::ProxyProtocolHosts
        ),
        since,
        key: Some(key),
    }
}

const fn other(name: &'static str, since: Since) -> Known {
    Known {
        name,
        is_global: false,
        since,
        key: None,
    }
}

const fn global(name: &'static str, since: Since) -> Known {
    Known {
        name,
        is_global: true,
        since,
        key: None,
    }
}

/// Settings of the manual pages of rsync 3.0.0 to 3.5.2.
const KNOWN: &[Known] = &[
    judged(Key::Address, Since::Always),
    judged(Key::AuthDigest, Since::Version(3, 5, 0)),
    judged(Key::AuthUsers, Since::Always),
    judged(Key::EarlyExec, Since::Version(3, 2, 0)),
    judged(Key::Exclude, Since::Always),
    judged(Key::ExcludeFrom, Since::Always),
    judged(Key::Filter, Since::Always),
    judged(Key::Gid, Since::Always),
    judged(Key::HostsAllow, Since::Always),
    judged(Key::HostsDeny, Since::Always),
    judged(Key::IncomingChmod, Since::Always),
    judged(Key::InsecureLinks, Since::Hardened),
    judged(Key::List, Since::Always),
    judged(Key::MaxConnections, Since::Always),
    judged(Key::MungeSymlinks, Since::Always),
    judged(Key::NameConverter, Since::Version(3, 2, 3)),
    judged(Key::Path, Since::Always),
    judged(Key::PostXferExec, Since::Always),
    judged(Key::PreXferExec, Since::Always),
    judged(Key::ProxyProtocol, Since::Version(3, 2, 0)),
    judged(Key::ProxyProtocolHosts, Since::Hardened),
    judged(Key::ReadOnly, Since::Always),
    judged(Key::RefuseOptions, Since::Always),
    judged(Key::SecretsFile, Since::Always),
    judged(Key::StrictModes, Since::Always),
    judged(Key::TransferLogging, Since::Always),
    judged(Key::Uid, Since::Always),
    judged(Key::UseChroot, Since::Always),
    judged(Key::WriteOnly, Since::Always),
    global("listen backlog", Since::Version(3, 1, 0)),
    global("motd file", Since::Always),
    global("pid file", Since::Always),
    global("port", Since::Always),
    global("socket options", Since::Always),
    other("charset", Since::Always),
    other("comment", Since::Always),
    other("daemon chroot", Since::Version(3, 1, 3)),
    other("daemon gid", Since::Version(3, 1, 3)),
    other("daemon uid", Since::Version(3, 1, 3)),
    other("dont compress", Since::Always),
    other("fake super", Since::Always),
    other("forward lookup", Since::Version(3, 1, 0)),
    other("ignore errors", Since::Always),
    other("ignore nonreadable", Since::Always),
    other("include", Since::Always),
    other("include from", Since::Always),
    other("lock file", Since::Always),
    other("log file", Since::Always),
    other("log format", Since::Always),
    other("max verbosity", Since::Always),
    other("numeric ids", Since::Always),
    other("open noatime", Since::Version(3, 2, 3)),
    other("outgoing chmod", Since::Always),
    other("reverse lookup", Since::Version(3, 1, 0)),
    other("syslog facility", Since::Always),
    other("syslog tag", Since::Version(3, 1, 3)),
    // Documented since 3.4.2, but older versions had it.
    other("temp dir", Since::Always),
    other("timeout", Since::Always),
];

pub(crate) fn find(name: Text<'_>) -> Option<&'static Known> {
    KNOWN.iter().find(|known| name.is_name(known.name))
}

/// A value with its line.
#[derive(Clone, Copy)]
pub(crate) struct Setting<'a> {
    pub(crate) value: Text<'a>,
    pub(crate) line: u32,
}

/// The judged settings of the defaults or of a module.
#[derive(Clone, Copy)]
pub(crate) struct Settings<'a>([Option<Setting<'a>>; Key::COUNT]);

impl<'a> Settings<'a> {
    pub(crate) const NONE: Self = Self([None; Key::COUNT]);

    pub(crate) fn get(&self, key: Key) -> Option<Setting<'a>> {
        self.0.get(key as usize).copied().flatten()
    }

    pub(crate) fn set(&mut self, key: Key, setting: Setting<'a>) {
        if let Some(slot) = self.0.get_mut(key as usize) {
            *slot = Some(setting);
        }
    }

    /// Fills what is missing with defaults.
    pub(crate) fn or(mut self, defaults: &Self) -> Self {
        for (slot, default) in self.0.iter_mut().zip(&defaults.0) {
            *slot = slot.or(*default);
        }
        self
    }

    /// The value, if there is one that is not empty.
    pub(crate) fn text(&self, key: Key) -> Option<Text<'a>> {
        self.get(key)
            .map(|setting| setting.value)
            .filter(|value| !value.is_blank())
    }

    /// The value of a switch. `weak` stands for a value that is not clear.
    pub(crate) fn flag(&self, key: Key, default: bool, weak: bool) -> bool {
        self.get(key)
            .map_or(default, |setting| flag(setting.value).unwrap_or(weak))
    }
}

/// Reads yes or no.
pub(crate) fn flag(value: Text<'_>) -> Option<bool> {
    let is = |words: [&str; 3]| words.iter().any(|word| value.is_word(word));
    if is(["yes", "true", "1"]) {
        Some(true)
    } else if is(["no", "false", "0"]) {
        Some(false)
    } else {
        None
    }
}

/// Reads a whole number.
pub(crate) fn number(value: Text<'_>) -> Option<i64> {
    let mut buffer = [0; 12];
    let digits = value.copy(&mut buffer)?;
    core::str::from_utf8(digits).ok()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_key_is_known_once() {
        assert_eq!(KNOWN.len(), 58);
        for key in Key::ALL {
            let hits = KNOWN.iter().filter(|known| known.key == Some(*key)).count();
            assert_eq!(hits, 1, "{key:?}");
        }
        for (index, known) in KNOWN.iter().enumerate() {
            let name = Text::new(known.name.as_bytes());
            assert!(!KNOWN.iter().skip(index + 1).any(|other| name.is_name(other.name)));
        }
    }

    #[test]
    fn names() {
        assert!(find(Text::new(b"Read  Only")).is_some_and(|known| known.name == "read only"));
        assert!(find(Text::new(b"hostsallow")).is_some());
        assert!(find(Text::new(b"auth user")).is_none());
        assert!(find(Text::new(b"")).is_none());
    }

    #[test]
    fn versions() {
        let exists = |name: &[u8], version| {
            find(Text::new(name)).is_some_and(|known| known.exists_in(version))
        };
        assert!(exists(b"insecure links", Version::new(3, 2, 8)));
        assert!(!exists(b"insecure links", Version::new(3, 4, 4)));
        assert!(!exists(b"auth digest", Version::new(3, 2, 8)));
        assert!(exists(b"auth digest", Version::new(3, 5, 0)));
        assert!(!exists(b"early exec", Version::new(3, 1, 3)));
    }

    #[test]
    fn values() {
        assert_eq!(flag(Text::new(b"YES")), Some(true));
        assert_eq!(flag(Text::new(b"0")), Some(false));
        assert_eq!(flag(Text::new(b"on")), None);
        assert_eq!(flag(Text::new(b"no # x")), None);
        assert_eq!(number(Text::new(b"-1")), Some(-1));
        assert_eq!(number(Text::new(b"ten")), None);
        assert_eq!(number(Text::new(b"")), None);
        assert_eq!(number(Text::new(b"1234567890123")), None);
    }

    #[test]
    fn defaults_fill_gaps() {
        let setting = |value, line| Setting {
            value: Text::new(value),
            line,
        };
        let mut defaults = Settings::NONE;
        defaults.set(Key::ReadOnly, setting(b"no", 1));
        defaults.set(Key::Uid, setting(b"root", 2));
        let mut own = Settings::NONE;
        own.set(Key::ReadOnly, setting(b"yes", 5));
        own.set(Key::Gid, setting(b"", 6));
        let all = own.or(&defaults);
        assert_eq!(all.get(Key::ReadOnly).map(|setting| setting.line), Some(5));
        assert_eq!(all.get(Key::Uid).map(|setting| setting.line), Some(2));
        assert!(all.text(Key::Gid).is_none());
        assert!(all.flag(Key::ReadOnly, false, false));
        assert!(all.flag(Key::List, true, false));
    }
}
