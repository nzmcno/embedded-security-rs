//! `hosts allow` and `hosts deny` of Samba.

use crate::finding::{FindingKind, Report, Severity};
use crate::reader::{Setting, Values};
use crate::settings::Key;
use crate::text::Text;

/// Shortest prefix of a network that counts as a limit: one block of 8 bits in
/// IPv4, 16 bits in IPv6. The numbers are this crate's own.
const MIN_PREFIX_V4: u32 = 8;
const MIN_PREFIX_V6: u32 = 16;

/// The lists of `[global]`.
#[derive(Clone, Copy)]
pub(crate) struct GlobalHosts {
    /// Whether the lists keep some hosts out.
    pub(crate) is_limited: bool,
    /// Whether there is an allow list, which then counts for all shares.
    has_allow: bool,
}

pub(crate) fn check_global(global: &Values<'_>, report: &mut dyn Report) -> GlobalHosts {
    let allow = global.filled(Key::HostsAllow);
    let deny = global.filled(Key::HostsDeny);
    GlobalHosts {
        is_limited: check(allow, deny, None, report),
        has_allow: allow.is_some(),
    }
}

/// Returns whether hosts are kept out of the share.
pub(crate) fn check_share(
    own: &Values<'_>,
    global: &Values<'_>,
    hosts: GlobalHosts,
    header: u32,
    report: &mut dyn Report,
) -> bool {
    let allow = own.filled(Key::HostsAllow);
    let deny = own.filled(Key::HostsDeny);
    if hosts.has_allow {
        if let Some(allow) = allow {
            let finding = allow.finding(Severity::Medium, FindingKind::HostsIgnored);
            report.add(finding.share(header));
        }
        hosts.is_limited
    } else if allow.is_some() || deny.is_some() {
        let deny = deny.or_else(|| global.filled(Key::HostsDeny));
        check(allow, deny, Some(header), report)
    } else {
        hosts.is_limited
    }
}

/// What a deny list covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Denied {
    Everybody,
    /// All of IPv4 and not all of IPv6.
    Ipv4,
    Some,
}

/// Judges two lists that work together. Returns whether they keep hosts out.
fn check(
    allow: Option<Setting<'_>>,
    deny: Option<Setting<'_>>,
    header: Option<u32>,
    report: &mut dyn Report,
) -> bool {
    let mut add = |setting: Setting<'_>, severity, kind| {
        let mut finding = setting.finding(severity, kind);
        finding.share = header;
        report.add(finding);
    };
    let mut is_wide = false;
    if let Some(allow) = allow {
        let (wide, has_names) = allowed(allow.value);
        is_wide = wide;
        if wide {
            add(allow, Severity::Medium, FindingKind::HostsWide);
        }
        if has_names {
            add(allow, Severity::Low, FindingKind::HostsByName);
        }
    }
    let Some(deny) = deny else {
        // A host that is not in the allow list is refused.
        return allow.is_some() && !is_wide;
    };
    match denied(deny.value) {
        Denied::Everybody => !is_wide,
        Denied::Ipv4 => {
            add(deny, Severity::Medium, FindingKind::HostsIpv4Only);
            false
        }
        Denied::Some if allow.is_some() => {
            add(deny, Severity::Medium, FindingKind::HostsUnclear);
            false
        }
        Denied::Some => {
            add(deny, Severity::Low, FindingKind::HostsDenyOnly);
            false
        }
    }
}

/// Whether an allow list covers everybody or a very large range, and whether it has
/// names. Exceptions are not used.
fn allowed(list: Text<'_>) -> (bool, bool) {
    let mut is_wide = false;
    let mut has_names = false;
    for word in list.words().take_while(|word| !word.is("except")) {
        if word.is("all") {
            is_wide = true;
        } else if let Some((address, prefix)) = word.network() {
            let shortest = if address.is_ipv4() {
                MIN_PREFIX_V4
            } else {
                MIN_PREFIX_V6
            };
            is_wide |= prefix < shortest;
        } else if !is_beginning(word) {
            has_names = true;
        }
    }
    (is_wide, has_names)
}

fn denied(list: Text<'_>) -> Denied {
    let mut has_all = false;
    let mut has_ipv4 = false;
    let mut has_ipv6 = false;
    for word in list.words() {
        if word.is("except") {
            return Denied::Some;
        }
        has_all |= word.is("all");
        if let Some((address, 0)) = word.network() {
            has_ipv4 |= address.is_ipv4();
            has_ipv6 |= address.is_ipv6();
        }
    }
    if has_all || (has_ipv4 && has_ipv6) {
        Denied::Everybody
    } else if has_ipv4 {
        Denied::Ipv4
    } else {
        Denied::Some
    }
}

/// Whether the word is the beginning of an IPv4 address, for example `192.168.1.`.
fn is_beginning(word: Text<'_>) -> bool {
    let mut last = b'.';
    for byte in word.bytes() {
        let fits = byte.is_ascii_digit() || (byte == b'.' && last != b'.');
        if !fits {
            return false;
        }
        last = byte;
    }
    last == b'.' && !word.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(text: &str) -> Text<'_> {
        Text::new(text.as_bytes())
    }

    #[test]
    fn allow_lists() {
        for (list, wide, names) in [
            ("192.168.1. 127.", false, false),
            ("192.168.1.0/24, 10.0.0.0/8", false, false),
            ("10.0.0.0/255.0.0.0", false, false),
            ("fd00::/16", false, false),
            ("ALL", true, false),
            ("all EXCEPT 192.0.2.1", true, false),
            ("0.0.0.0/1 128.0.0.0/1", true, false),
            ("0.0.0.0/0", true, false),
            ("::/0", true, false),
            ("192.168.1. EXCEPT ALL", false, false),
            ("pc1", false, true),
            ("@net, .example.org", false, true),
            ("192.168.1", false, true),
            (". ..", false, true),
        ] {
            assert_eq!(allowed(text(list)), (wide, names), "{list}");
        }
    }

    #[test]
    fn deny_lists() {
        for (list, expected) in [
            ("ALL", Denied::Everybody),
            ("192.0.2.1 all", Denied::Everybody),
            ("0.0.0.0/0 ::/0", Denied::Everybody),
            ("0.0.0.0/0", Denied::Ipv4),
            ("0.0.0.0/0.0.0.0", Denied::Ipv4),
            ("::/0", Denied::Some),
            ("192.0.2.", Denied::Some),
            ("ALL EXCEPT 192.0.2.", Denied::Some),
        ] {
            assert_eq!(denied(text(list)), expected, "{list}");
        }
    }
}
