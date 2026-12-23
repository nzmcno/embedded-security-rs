//! Reads the text of `rsyncd.conf` module by module.

use crate::finding::{Finding, FindingKind, Severity};
use crate::hosts::Hosts;
use crate::options::opens_new_files;
use crate::place::is_clear;
use crate::policy::Version;
use crate::settings::{find, flag, number, Key, Kind, Setting, Settings};
use crate::text::{lines, Split, Text, Words};
use crate::users::{rules, Access};
use crate::{MAX_LIST_ENTRIES, MAX_MODULES};

/// Longest path that is compared with others.
const MAX_PATH_LEN: usize = 4096;

const DIGESTS: [&str; 5] = ["sha512", "sha256", "sha1", "md5", "md4"];

/// A module with its own settings and the defaults that count for it.
pub(crate) struct Module<'a> {
    /// From 1, in the order of the text.
    pub(crate) number: u32,
    /// Line of its header.
    pub(crate) line: u32,
    pub(crate) name: Text<'a>,
    pub(crate) settings: Settings<'a>,
}

/// Receives what stands in the text, in its order.
pub(crate) trait Visitor<'a> {
    /// Something is wrong with a line.
    fn remark(&mut self, _finding: Finding) {}

    fn module(&mut self, module: &Module<'a>);

    /// The end of the text, with all settings for the whole daemon.
    fn end(&mut self, _globals: &Settings<'a>, _modules: u32) {}
}

/// Reads a text. Lines that have no clear meaning are reported and skipped.
pub(crate) fn read<'a>(
    text: &'a [u8],
    version: Option<Version>,
    visitor: &mut impl Visitor<'a>,
) {
    let mut reader = Reader {
        version,
        visitor,
        defaults: Settings::NONE,
        module: None,
        modules: 0,
        part: 0,
    };
    // A byte order mark would hide the first line.
    let text = text.strip_prefix(b"\xef\xbb\xbf").map_or(text, |rest| {
        reader.unclear(1);
        rest
    });
    for line in lines(text) {
        let body = line.text.trim();
        match body.first() {
            None => {}
            Some(b'#') => {
                if line.is_joined {
                    reader.unclear(line.number);
                }
            }
            Some(b'[') => {
                reader.finish();
                if !reader.header(body.without_first(), line.number) {
                    break;
                }
            }
            Some(b'&') => reader.directive(body.without_first(), line.number),
            Some(_) => reader.setting(body, line.number),
        }
    }
    reader.finish();
    reader.visitor.end(&reader.defaults, reader.modules);
}

struct Reader<'a, 'v, V> {
    version: Option<Version>,
    visitor: &'v mut V,
    /// Defaults for modules, and the settings of the whole daemon.
    defaults: Settings<'a>,
    /// The module that is being read. `None` in a part with defaults.
    module: Option<Module<'a>>,
    modules: u32,
    /// Line of the last header.
    part: u32,
}

impl<'a, V: Visitor<'a>> Reader<'a, '_, V> {
    /// Ends a module. Its defaults are the ones that were read before it.
    fn finish(&mut self) {
        if let Some(module) = self.module.take() {
            self.visitor.module(&Module {
                settings: module.settings.or(&self.defaults),
                ..module
            });
        }
    }

    fn unclear(&mut self, line: u32) {
        self.remark(Finding::new(Severity::Medium, FindingKind::LineUnclear).at(line));
    }

    /// Reports something about a line, with the module it stands in.
    fn remark(&mut self, finding: Finding) {
        self.visitor.remark(match &self.module {
            Some(module) => finding.module(module.number),
            None => finding,
        });
    }

    /// Begins a module or a part with defaults. `false` if there are too many
    /// modules.
    fn header(&mut self, text: Text<'a>, line: u32) -> bool {
        self.part = line;
        let (name, behind, is_closed) = text
            .split_once(b']')
            .map_or((text, Text::new(b""), false), |(name, behind)| {
                (name, behind, true)
            });
        let name = name.trim();
        if is_closed && name.is("global") {
            if !behind.is_blank() {
                self.unclear(line);
            }
            if self.version.is_some_and(|version| version.is_before(3, 1, 3)) {
                self.remark(
                    Finding::new(Severity::Medium, FindingKind::SettingTooNew)
                        .at(line)
                        .named("[global]"),
                );
            }
            return true;
        }
        if usize::try_from(self.modules).map_or(true, |modules| modules >= MAX_MODULES) {
            self.remark(Finding::new(Severity::High, FindingKind::TooManyModules).at(line));
            return false;
        }
        self.modules = self.modules.saturating_add(1);
        self.module = Some(Module {
            number: self.modules,
            line,
            name,
            settings: Settings::NONE,
        });
        let is_doubtful = name.is_blank()
            || name.is_word("global")
            || name.is_misleading()
            || name.bytes().any(|byte| byte == b'/');
        if !is_closed || !behind.is_blank() || is_doubtful {
            self.unclear(line);
        }
        true
    }

    fn directive(&mut self, text: Text<'a>, line: u32) {
        let is_known = text
            .words(Split::Blanks)
            .next()
            .is_some_and(|word| word.is_word("include") || word.is_word("merge"));
        if is_known {
            self.remark(Finding::new(Severity::High, FindingKind::IncludeNotSeen).at(line));
        } else {
            self.unclear(line);
        }
    }

    fn setting(&mut self, text: Text<'a>, line: u32) {
        // Many programs take a semicolon for a comment. For rsync this is not
        // documented.
        let parts = text
            .split_once(b'=')
            .filter(|_| text.first() != Some(b';'));
        let Some((name, value)) = parts else {
            self.unclear(line);
            return;
        };
        if text.is_misleading() {
            self.unclear(line);
        }
        let Some(known) = find(name) else {
            self.remark(Finding::new(Severity::Medium, FindingKind::SettingUnknown).at(line));
            return;
        };
        let finding = |severity, kind| Finding::new(severity, kind).at(line).named(known.name);
        if self.version.is_some_and(|version| !known.exists_in(version)) {
            self.remark(finding(Severity::Medium, FindingKind::SettingTooNew));
            return;
        }
        if known.is_global && self.module.is_some() {
            self.remark(finding(Severity::Medium, FindingKind::SettingMisplaced));
            return;
        }
        let Some(key) = known.key else {
            return;
        };
        let value = value.trim();
        if let Some((severity, kind)) = check(key, value, self.version) {
            self.remark(finding(severity, kind));
        }
        if !known.is_global && self.module.is_none() && self.modules > 0 {
            self.remark(finding(Severity::Medium, FindingKind::DefaultLate));
        }
        let settings = match &mut self.module {
            Some(module) => &mut module.settings,
            None => &mut self.defaults,
        };
        let before = settings.get(key);
        settings.set(key, Setting { value, line });
        // A default may change between two modules, a setting of the daemon counts
        // once.
        if before.is_some_and(|setting| known.is_global || setting.line > self.part) {
            self.remark(finding(Severity::Medium, FindingKind::SettingRepeated));
        }
    }
}

/// Whether a value has a documented form.
fn check(key: Key, value: Text<'_>, version: Option<Version>) -> Option<(Severity, FindingKind)> {
    const UNCLEAR: Option<(Severity, FindingKind)> =
        Some((Severity::Medium, FindingKind::ValueUnclear));
    let kind = key.kind();
    let entries = match kind {
        Kind::Users => value.entries(),
        Kind::Hosts => value.words(Split::BlanksAndCommas),
        _ => value.words(Split::Blanks),
    };
    if is_long(entries) {
        return Some((Severity::High, FindingKind::ListTooLong));
    }
    if matches!(kind, Kind::Words | Kind::Command) {
        // An empty value takes a default away.
        return None;
    }
    if value.is_blank() {
        return UNCLEAR;
    }
    if value.has_variable() {
        let severity = if kind == Kind::Path {
            Severity::Low
        } else {
            Severity::Medium
        };
        return Some((severity, FindingKind::ValueVariable));
    }
    let is_clear = match kind {
        Kind::Text | Kind::Words | Kind::Command => true,
        Kind::Flag => flag(value).is_some(),
        Kind::Number => number(value).is_some(),
        Kind::Path => is_clear(value) && value.raw_len() <= MAX_PATH_LEN,
        Kind::Hosts => {
            value.words(Split::BlanksAndCommas).next().is_some()
                && !Hosts::read(value).is_unclear
        }
        Kind::Digest => DIGESTS.iter().any(|name| value.is_word(name)),
        Kind::Modes => opens_new_files(value).is_some(),
        Kind::Users => {
            let is_old = version.is_some_and(|version| version.is_before(3, 1, 0));
            if is_old && rules(value).any(|rule| rule.is_extended()) {
                return Some((Severity::Medium, FindingKind::SettingTooNew));
            }
            rules(value).next().is_some()
                && !rules(value).any(|rule| rule.name.is_blank() || rule.access == Access::Unclear)
        }
    };
    if is_clear {
        None
    } else {
        UNCLEAR
    }
}

fn is_long(mut words: Words<'_>) -> bool {
    words.nth(MAX_LIST_ENTRIES).is_some()
}

/// The path, if it can be compared with others.
pub(crate) fn path<'a>(settings: &Settings<'a>, key: Key) -> Option<Text<'a>> {
    settings
        .text(key)
        .filter(|path| is_clear(*path) && path.raw_len() <= MAX_PATH_LEN)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::{String, ToString};
    use std::vec::Vec;

    #[derive(Default)]
    struct Log(Vec<String>);

    impl<'a> Visitor<'a> for Log {
        fn remark(&mut self, finding: Finding) {
            let line = finding.line.unwrap_or(0);
            self.0.push(std::format!("{} {line}", finding.kind.code()));
        }

        fn module(&mut self, module: &Module<'a>) {
            let line = module.settings.get(Key::ReadOnly).map_or(0, |setting| setting.line);
            self.0.push(std::format!("module {} {} {line}", module.number, module.line));
        }

        fn end(&mut self, _globals: &Settings<'a>, modules: u32) {
            self.0.push(modules.to_string());
        }
    }

    fn log(text: &str) -> Vec<String> {
        let mut log = Log::default();
        read(text.as_bytes(), None, &mut log);
        log.0
    }

    #[test]
    fn defaults_count_from_their_place() {
        let text = "read only = no\n[a]\n[b]\nread only = yes\n[global]\nread only = 1\n[c]\n";
        assert_eq!(
            log(text),
            [
                "module 1 2 1",
                "module 2 3 4",
                "RSY-DEFAULT-LATE 6",
                "module 3 7 6",
                "3"
            ]
        );
    }

    #[test]
    fn repeated_settings() {
        assert_eq!(
            log("read only = 1\n[a]\nread only = 0\nReadOnly = 1\n"),
            ["RSY-SETTING-REPEATED 4", "module 1 2 4", "1"]
        );
        assert_eq!(
            log("address = 192.0.2.1\n[global]\naddress = 127.0.0.1\n"),
            ["RSY-SETTING-REPEATED 3", "0"]
        );
    }

    #[test]
    fn values() {
        let check = |key, value: &str| {
            check(key, Text::new(value.as_bytes()), None).map(|(_, kind)| kind.code())
        };
        for (key, value) in [
            (Key::ReadOnly, "TRUE"),
            (Key::MaxConnections, "-1"),
            (Key::Path, "/srv/a b"),
            (Key::HostsAllow, "192.0.2.0/24, host.example"),
            (Key::AuthUsers, "ann, @staff:ro"),
            (Key::AuthDigest, "sha256"),
            (Key::IncomingChmod, "Du=rwx"),
            (Key::RefuseOptions, ""),
            (Key::PreXferExec, "/bin/x %RSYNC_PID%"),
        ] {
            assert_eq!(check(key, value), None, "{value}");
        }
        for (key, value) in [
            (Key::ReadOnly, "on"),
            (Key::MaxConnections, "none"),
            (Key::Path, "srv"),
            (Key::Path, "/srv/../etc"),
            (Key::HostsAllow, ","),
            (Key::HostsAllow, "192.168.1."),
            (Key::AuthUsers, ","),
            (Key::AuthUsers, "ann:r"),
            (Key::AuthUsers, ""),
            (Key::AuthDigest, "sha3"),
            (Key::IncomingChmod, "x"),
        ] {
            assert_eq!(check(key, value), Some("RSY-VALUE-UNCLEAR"), "{value}");
        }
        assert_eq!(check(Key::Uid, "%RSYNC_USER_NAME%"), Some("RSY-VALUE-VARIABLE"));
        assert_eq!(check(Key::Filter, &"a ".repeat(128)), None);
        assert_eq!(check(Key::Filter, &"a ".repeat(129)), Some("RSY-LIST-TOO-LONG"));
    }
}
