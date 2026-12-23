//! Names of settings as they are written in the files.
//!
//! The first separator, `.` or `/`, decides how the rest is read. The other one is then an
//! ordinary character that stands for the first: `eth0/100` in a name with dots and `eth0.100` in a
//! name with slashes are the same interface.

use crate::Setting;

/// Names of the kernel that are one letter off a name of the table.
const NOT_A_MISTAKE: &[&str] = &["arp_filter"];

/// Shorter names are not compared letter by letter.
const MIN_LEN_FOR_TYPO: usize = 8;

/// An interface, or a pattern in its place. It has no `Debug`, so that no name can be printed.
#[derive(Clone, Copy)]
pub(crate) struct Interface<'a> {
    text: &'a [u8],
    separator: u8,
}

impl Interface<'_> {
    pub(crate) fn is_pattern(self) -> bool {
        self.text.iter().any(|&byte| is_wildcard(byte))
    }

    /// Whether the name contains the separator, as `eth0.100` in a name with dots.
    pub(crate) fn is_split(self) -> bool {
        self.text.contains(&self.separator)
    }

    fn is_same(self, other: Interface<'_>) -> bool {
        let same_byte = |(&a, &b): (&u8, &u8)| {
            in_slash_form(self.separator, a) == in_slash_form(other.separator, b)
        };
        self.text.len() == other.text.len() && self.text.iter().zip(other.text).all(same_byte)
    }
}

/// A byte of a name as it is in the path below `/proc/sys`.
const fn in_slash_form(separator: u8, byte: u8) -> u8 {
    match (separator, byte) {
        (b'.', b'.') => b'/',
        (b'.', b'/') => b'.',
        _ => byte,
    }
}

const fn is_wildcard(byte: u8) -> bool {
    matches!(byte, b'*' | b'?' | b'[' | b'{')
}

/// For what a line sets a value.
#[derive(Clone, Copy)]
pub(crate) enum Scope<'a> {
    /// The setting exists only once.
    Global,
    /// `conf.all`
    All,
    /// `conf.default`
    Default,
    /// `conf.*`
    Every,
    Named(Interface<'a>),
}

impl Scope<'_> {
    pub(crate) fn is_same(self, other: Scope<'_>) -> bool {
        match (self, other) {
            (Scope::Global, Scope::Global)
            | (Scope::All, Scope::All)
            | (Scope::Default, Scope::Default)
            | (Scope::Every, Scope::Every) => true,
            (Scope::Named(a), Scope::Named(b)) => a.is_same(b),
            _ => false,
        }
    }
}

/// What a name refers to.
#[derive(Clone, Copy)]
pub(crate) enum Target<'a> {
    Known(Setting, Scope<'a>),
    /// Close to the name of a setting, but not equal.
    LikelyWrong(Setting),
    /// A pattern that may match a setting of the table.
    Pattern,
    /// Has a character or an empty part that names do not have.
    Unusual,
    /// Not in the table.
    Other,
}

/// A name, without blanks at its ends.
#[derive(Clone, Copy)]
pub(crate) struct Name<'a> {
    text: &'a [u8],
    separator: u8,
    /// It began with a slash, as a path does.
    pub(crate) has_leading_slash: bool,
}

impl<'a> Name<'a> {
    pub(crate) fn new(text: &'a [u8]) -> Self {
        let start = text.iter().take_while(|&&byte| byte == b'/').count();
        let text_without = text.get(start..).unwrap_or(&[]);
        let separator = if start > 0 {
            b'/'
        } else {
            text_without
                .iter()
                .copied()
                .find(|&byte| is_separator(byte))
                .unwrap_or(b'.')
        };
        Self {
            text: text_without,
            separator,
            has_leading_slash: start > 0,
        }
    }

    pub(crate) fn has_slash(self) -> bool {
        self.has_leading_slash || self.text.contains(&b'/')
    }

    pub(crate) fn target(self) -> Target<'a> {
        if self.is_unusual() {
            return Target::Unusual;
        }
        for setting in Setting::ALL {
            if let Some(scope) = self.scope_in(setting) {
                return Target::Known(setting, scope);
            }
        }
        if self.text.iter().any(|&byte| is_wildcard(byte)) {
            return if self.may_match_setting() {
                Target::Pattern
            } else {
                Target::Other
            };
        }
        let settings = Setting::ALL.into_iter();
        let close = settings
            .clone()
            .find(|&setting| self.is_in_other_place(setting))
            .or_else(|| settings.clone().find(|&setting| self.has_typo_of(setting)));
        close.map_or(Target::Other, Target::LikelyWrong)
    }

    fn is_unusual(self) -> bool {
        let has_unusual_byte = self.text.iter().any(|&byte| {
            !byte.is_ascii_graphic() || matches!(byte, b'"' | b'\'' | b'\\' | b'#' | b';')
        });
        // A part of nothing but separators is empty, `.` or `..` in the path.
        has_unusual_byte
            || self.text.starts_with(b"-")
            || self
                .text
                .split(|&byte| byte == self.separator)
                .any(|part| part.iter().all(|&byte| is_separator(byte)))
    }

    /// The part behind the last separator.
    fn leaf(self) -> &'a [u8] {
        self.text
            .rsplit(|&byte| byte == self.separator)
            .next()
            .unwrap_or(self.text)
    }

    /// Compares with a name of the table that has no placeholder.
    fn equals(self, text: &[u8], name: &str) -> bool {
        text.len() == name.len()
            && text.iter().zip(name.as_bytes()).all(|(&byte, &known)| {
                if known == b'.' {
                    byte == self.separator
                } else {
                    byte == known
                }
            })
    }

    fn scope_in(self, setting: Setting) -> Option<Scope<'a>> {
        let name = setting.name();
        let Some((prefix, leaf)) = name.split_once(".*.") else {
            return self.equals(self.text, name).then_some(Scope::Global);
        };
        let (start, rest) = self.text.split_at_checked(prefix.len())?;
        if !self.equals(start, prefix) {
            return None;
        }
        let (separator, rest) = rest.split_first()?;
        let end = rest.iter().rposition(|&byte| byte == self.separator)?;
        if *separator != self.separator || self.leaf() != leaf.as_bytes() {
            return None;
        }
        let interface = rest.get(..end)?;
        Some(match interface {
            b"all" => Scope::All,
            b"default" => Scope::Default,
            b"*" => Scope::Every,
            _ => Scope::Named(Interface {
                text: interface,
                separator: self.separator,
            }),
        })
    }

    /// Whether a pattern may match a setting of the table. Only the text before the first wildcard
    /// and a last part without one are compared.
    fn may_match_setting(self) -> bool {
        let is_literal = |byte: &&u8| !is_wildcard(**byte);
        let leaf = self.leaf();
        let leaf_is_pattern = leaf.iter().any(|&byte| is_wildcard(byte));
        Setting::ALL.iter().any(|setting| {
            if !leaf_is_pattern && leaf != setting.leaf().as_bytes() {
                return false;
            }
            let mut known = setting.name().bytes();
            for &byte in self.text.iter().take_while(is_literal) {
                match known.next() {
                    // From here on the name can be that of any interface.
                    Some(b'*') => return true,
                    Some(b'.') if byte == self.separator => {}
                    Some(expected) if expected != b'.' && expected == byte => {}
                    _ => return false,
                }
            }
            true
        })
    }

    /// Whether the last word is that of the setting, in another place, letter case, or behind the
    /// wrong separator.
    fn is_in_other_place(self, setting: Setting) -> bool {
        let word = self.last_word();
        let known = setting.leaf().as_bytes();
        word.len() == known.len() && word.iter().zip(known).all(|(&a, &b)| fold(a) == fold(b))
    }

    /// Whether the last word is one letter off that of the setting, in the same group, such as
    /// `kernel`.
    fn has_typo_of(self, setting: Setting) -> bool {
        let word = self.last_word();
        let known = setting.leaf().as_bytes();
        known.len() >= MIN_LEN_FOR_TYPO
            && differs_by_one_edit_at_most(word, known)
            && first_word(self.text) == first_word(setting.name().as_bytes())
            && !NOT_A_MISTAKE.iter().any(|name| name.as_bytes() == word)
    }

    /// The part behind the last separator of either kind.
    fn last_word(self) -> &'a [u8] {
        self.text
            .rsplit(|&byte| is_separator(byte))
            .next()
            .unwrap_or(self.text)
    }
}

fn first_word(text: &[u8]) -> &[u8] {
    text.split(|&byte| is_separator(byte))
        .next()
        .unwrap_or(text)
}

const fn is_separator(byte: u8) -> bool {
    matches!(byte, b'.' | b'/')
}

/// Letter case and the two kinds of dashes are what people mix up.
const fn fold(byte: u8) -> u8 {
    if byte == b'-' {
        b'_'
    } else {
        byte.to_ascii_lowercase()
    }
}

/// Whether one inserted, missing or other byte is the only difference.
fn differs_by_one_edit_at_most(a: &[u8], b: &[u8]) -> bool {
    let start = a
        .iter()
        .zip(b)
        .take_while(|&(&a, &b)| fold(a) == fold(b))
        .count();
    let a = a.get(start..).unwrap_or(&[]);
    let b = b.get(start..).unwrap_or(&[]);
    let end = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|&(&a, &b)| fold(a) == fold(b))
        .count();
    a.len().saturating_sub(end) <= 1 && b.len().saturating_sub(end) <= 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::String;

    /// Setting and scope, or a word for the other cases.
    fn show(name: &str) -> String {
        match Name::new(name.as_bytes()).target() {
            Target::Known(setting, scope) => {
                let scope = match scope {
                    Scope::Global => "",
                    Scope::All => " all",
                    Scope::Default => " default",
                    Scope::Every => " every",
                    Scope::Named(interface) if interface.is_split() => " split",
                    Scope::Named(interface) if interface.is_pattern() => " some",
                    Scope::Named(_) => " named",
                };
                format!("{setting:?}{scope}")
            }
            Target::LikelyWrong(setting) => format!("wrong {setting:?}"),
            Target::Pattern => "pattern".into(),
            Target::Unusual => "unusual".into(),
            Target::Other => "other".into(),
        }
    }

    #[test]
    fn every_name_of_the_table_is_found() {
        for setting in Setting::ALL {
            let dots = setting.name().replace('*', "all");
            let slashes = dots.replace('.', "/");
            let scope = if setting.rule().is_some() { " all" } else { "" };
            for name in [dots, slashes] {
                assert_eq!(show(&name), format!("{setting:?}{scope}"), "{name}");
            }
        }
    }

    #[test]
    fn interfaces() {
        assert_eq!(show("net.ipv4.conf.default.rp_filter"), "RpFilter default");
        assert_eq!(show("net/ipv4/conf/*/rp_filter"), "RpFilter every");
        assert_eq!(show("net.ipv4.conf.eth0.rp_filter"), "RpFilter named");
        assert_eq!(show("net.ipv4.conf.eth0/100.rp_filter"), "RpFilter named");
        assert_eq!(show("net/ipv4/conf/eth0.100/rp_filter"), "RpFilter named");
        assert_eq!(show("net.ipv4.conf.eth0.100.rp_filter"), "RpFilter split");
        assert_eq!(show("net.ipv4.conf.eth*.rp_filter"), "RpFilter some");
        assert_eq!(show("net.ipv4.conf.rp_filter"), "wrong RpFilter");
    }

    #[test]
    fn both_forms_name_the_same_interface() {
        let scope = |name: &'static str| match Name::new(name.as_bytes()).target() {
            Target::Known(_, scope) => scope,
            _ => panic!("{name}"),
        };
        let dots = scope("net.ipv4.conf.eth0/100.rp_filter");
        assert!(dots.is_same(scope("net/ipv4/conf/eth0.100/rp_filter")));
        assert!(!dots.is_same(scope("net.ipv4.conf.eth0.100.rp_filter")));
        assert!(!dots.is_same(scope("net.ipv4.conf.eth0/101.rp_filter")));
        assert!(!dots.is_same(scope("net.ipv4.conf.eth0.rp_filter")));
        assert!(!dots.is_same(Scope::All));
        assert!(Scope::Every.is_same(Scope::Every));
    }

    #[test]
    fn slash_at_the_start() {
        let name = Name::new(b"/kernel/sysrq");
        assert!(name.has_leading_slash);
        assert!(matches!(name.target(), Target::Known(Setting::Sysrq, Scope::Global)));
        // The slash comes first, so the dot is part of a name.
        assert_eq!(show("/kernel.sysrq"), "wrong Sysrq");
        assert!(Name::new(b"kernel/sysrq").has_slash());
        assert!(!Name::new(b"kernel.sysrq").has_slash());
    }

    #[test]
    fn mixed_separators_are_not_the_same_name() {
        // `kernel.yama/ptrace_scope` is the file `yama.ptrace_scope` in `kernel`.
        assert_eq!(show("kernel.yama/ptrace_scope"), "wrong PtraceScope");
        assert_eq!(show("kernel/yama.ptrace_scope"), "wrong PtraceScope");
        assert_eq!(show("net.ipv4.conf.all/rp_filter"), "wrong RpFilter");
    }

    #[test]
    fn unusual_names() {
        for name in [
            "", ".", "..", "kernel..sysrq", "kernel.", ".kernel.sysrq", "kernel/../sysrq",
            "kernel/./sysrq", "kernel. sysrq", "\"kernel.sysrq", "-kernel.sysrq", "k\u{e9}rnel.sysrq",
        ] {
            assert_eq!(show(name), "unusual", "{name:?}");
        }
    }

    #[test]
    fn likely_mistakes() {
        for (name, setting) in [
            ("Kernel.sysrq", "Sysrq"),
            ("kernel.SysRq", "Sysrq"),
            ("sysrq", "Sysrq"),
            ("kernel.suid_dumpable", "SuidDumpable"),
            ("net.ipv6.conf.all.rp_filter", "RpFilter"),
            ("net.ipv4.conf.all.accept_ra", "AcceptRa"),
            ("net.ipv4.tcp_syncookie", "TcpSyncookies"),
            ("net.ipv4.tcp-syncookies", "TcpSyncookies"),
            ("net.ipv4.conf.all.accept_redirect", "Ipv4AcceptRedirects"),
            ("net.bridge.bridge_nf_call_iptables", "BridgeCallIptables"),
            ("net.bridge.bridge_nf_call_ip6tables", "BridgeCallIp6tables"),
            ("kernel.kptr_restrlct", "KptrRestrict"),
            ("kernel.kexec_load_disable", "KexecLoadDisabled"),
        ] {
            assert_eq!(show(name), format!("wrong {setting}"), "{name}");
        }
    }

    #[test]
    fn other_settings() {
        for name in [
            "vm.swappiness",
            "net.ipv4.conf.all.arp_filter",
            "net.ipv4.conf.all.mc_forwarding",
            "net.ipv4.icmp_echo_ignore_all",
            "kernel.pid_max",
            "kernel.panics",
            "net.ipv4.neigh.*.gc_stale_time",
            "net.ipv4.conf.*.arp_notify",
            "fs.inotify.*",
        ] {
            assert_eq!(show(name), "other", "{name}");
        }
    }

    #[test]
    fn patterns() {
        for name in [
            "kernel.*",
            "kernel.*_restrict",
            "net.ipv4.conf.*.*",
            "net.ipv4.conf.eth0.*",
            "net.ipv?.conf.all.rp_filter",
            "*",
            "net.*.*.*.accept_redirects",
        ] {
            assert_eq!(show(name), "pattern", "{name}");
        }
    }

    #[test]
    fn one_edit() {
        for (a, b, expected) in [
            ("abc", "abc", true),
            ("abc", "ab", true),
            ("abc", "xabc", true),
            ("abc", "axc", true),
            ("aab", "ab", true),
            ("abc", "acb", false),
            ("abc", "a", false),
            ("", "", true),
            ("", "a", true),
            ("A-c", "a_c", true),
        ] {
            assert_eq!(
                differs_by_one_edit_at_most(a.as_bytes(), b.as_bytes()),
                expected,
                "{a} {b}"
            );
        }
    }
}
