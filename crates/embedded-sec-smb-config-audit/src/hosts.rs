//! `hosts allow` and `hosts deny` of Samba.

use crate::finding::{FindingKind, Report, Severity};
use crate::reader::{Setting, Values};
use crate::settings::Key;
use crate::text::Text;

/// Shortest prefix of a network that counts as a limit: one block of 8 bits in
/// IPv4, 16 bits in IPv6. The numbers are this crate's own.
const MIN_PREFIX_V4: u32 = 8;
const MIN_PREFIX_V6: u32 = 16;

/// Judges the lists of `[global]`, which count for every connection to the server.
/// Returns whether they keep hosts out.
pub(crate) fn check_global(global: &Values<'_>, report: &mut dyn Report) -> bool {
    let allow = global.filled(Key::HostsAllow);
    let deny = global.filled(Key::HostsDeny);
    check(allow, deny, None, report)
}

/// Judges the lists of a share. A client has to pass them after those of `[global]`.
/// Returns whether hosts are kept out of the share.
///
/// `defaults` are the settings that the share takes from `[global]`, `is_limited` is
/// the result of [`check_global`].
pub(crate) fn check_share(
    own: &Values<'_>,
    defaults: &Values<'_>,
    is_limited: bool,
    header: u32,
    report: &mut dyn Report,
) -> bool {
    let own_allow = own.get(Key::HostsAllow);
    let own_deny = own.get(Key::HostsDeny);
    if own_allow.is_none() && own_deny.is_none() {
        return is_limited;
    }
    let allow_everywhere = defaults.filled(Key::HostsAllow);
    if let Some(allow) = own_allow.filter(|allow| !allow.value.is_empty()) {
        if allow_everywhere.is_some() {
            let finding = allow.finding(Severity::Info, FindingKind::HostsTwice);
            report.add(finding.share(header));
        }
    }
    // An empty list in the share removes the default, not the check for the server.
    let is_filled = |setting: &Setting<'_>| !setting.value.is_empty();
    let allow = own_allow.or(allow_everywhere).filter(is_filled);
    let deny = own_deny.or(defaults.get(Key::HostsDeny)).filter(is_filled);
    check(allow, deny, Some(header), report) || is_limited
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
        // In a list, FAIL fits everybody like ALL.
        if word.is("all") || word.is("fail") || is_wide_pattern(word) {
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
        has_all |= word.is("all") || word.is("fail");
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

const fn is_wildcard(byte: u8) -> bool {
    matches!(byte, b'*' | b'?')
}

/// Whether the word has a wildcard and fits very many IP addresses: it has no
/// letters, and the wildcard stands before the first complete group.
fn is_wide_pattern(word: Text<'_>) -> bool {
    word.bytes()
        .take_while(|byte| !matches!(byte, b'.' | b':'))
        .any(is_wildcard)
        && word
            .bytes()
            .all(|byte| is_wildcard(byte) || matches!(byte, b'.' | b':' | b'0'..=b'9'))
}

/// Whether the word is the beginning of an IPv4 address, for example `192.168.1.` or
/// `192.168.1.*`.
fn is_beginning(word: Text<'_>) -> bool {
    let mut last = b'.';
    let mut has_wildcard = false;
    for byte in word.bytes() {
        let is_wild = is_wildcard(byte);
        let fits = byte.is_ascii_digit() || is_wild || (byte == b'.' && last != b'.');
        if !fits {
            return false;
        }
        has_wildcard |= is_wild;
        last = byte;
    }
    (last == b'.' || has_wildcard) && !word.is_empty()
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
            ("192.168.1.;ALL", true, false),
            ("fail", true, false),
            ("*", true, false),
            ("1*.2.3.4", true, false),
            ("*:*", true, false),
            ("192.168.1.*", false, false),
            ("*.example.org", false, true),
            ("LOCAL", false, true),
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
            ("192.0.2.1;FAIL", Denied::Everybody),
            ("*", Denied::Some),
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
