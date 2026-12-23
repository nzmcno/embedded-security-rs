//! Words of a kernel command line that weaken verification.

use crate::finding::Finding;

/// Programs that give a command line to whoever is at the console. AVB is used outside Android as
/// well, so this is not only Android's `sh` (mksh). `toolbox` is not here: Android documents it as
/// a set of single tools without a shell.
const SHELLS: [&[u8]; 11] = [
    b"sh", b"ash", b"bash", b"busybox", b"dash", b"hush", b"ksh", b"mksh", b"sulogin", b"toybox",
    b"zsh",
];

/// Judges every word and reports it with its offset in `text`.
///
/// Text behind a NUL is judged too, although libavb loses it. Quotes do not protect blanks here:
/// `dm="... ignore_corruption ..."` is one parameter for the kernel, and its options matter. A
/// quote that is not closed is reported with its own offset, once for each text between NULs.
pub(crate) fn judge(text: &[u8], mut report: impl FnMut(Finding, usize)) {
    let mut offset: usize = 0;
    for word in text.split(|b| is_separator(*b)) {
        if !word.is_empty() {
            judge_word(word, |finding| report(finding, offset));
        }
        offset = offset.saturating_add(word.len()).saturating_add(1);
    }

    let mut offset: usize = 0;
    for part in text.split(|b| *b == 0) {
        if let Some(quote) = open_quote(part) {
            report(Finding::CmdlineQuoteOpen, offset.saturating_add(quote));
        }
        offset = offset.saturating_add(part.len()).saturating_add(1);
    }
}

/// Position of a double quote that no other one closes.
fn open_quote(text: &[u8]) -> Option<usize> {
    let mut open = None;
    for (position, byte) in text.iter().enumerate() {
        if *byte == b'"' {
            open = if open.is_none() { Some(position) } else { None };
        }
    }
    open
}

/// What the kernel takes for a blank (0xA0 is one in its table), and NUL.
fn is_separator(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r' | 0xA0 | 0)
}

fn judge_word(word: &[u8], mut report: impl FnMut(Finding)) {
    // Options of a device mapper table, alone or between commas and semicolons.
    let mut weak_option = false;
    for option in verity_options(word).split(|b| matches!(b, b',' | b';')) {
        let option = unquote(option);
        let finding = if is_option(option, b"ignore_corruption") {
            Finding::CmdlineVerityWeak
        } else if is_option(option, b"check_at_most_once") {
            Finding::CmdlineCheckOnce
        } else {
            continue;
        };
        report(finding);
        weak_option = true;
    }
    if weak_option {
        return;
    }

    let mut parts = unquote(word).splitn(2, |b| *b == b'=');
    let key = parts.next().unwrap_or_default();
    let Some(value) = parts.next().map(unquote) else {
        report(Finding::CmdlineOther);
        return;
    };
    match key {
        b"androidboot.veritymode" => report(match value {
            b"enforcing" | b"eio" | b"panicking" => Finding::CmdlineVerityFixed,
            b"logging" | b"disabled" | b"ignore_corruption" => Finding::CmdlineVerityWeak,
            _ => Finding::CmdlineValueUnclear,
        }),
        b"androidboot.selinux" => match value {
            b"enforcing" => {}
            b"permissive" => report(Finding::CmdlineSelinuxOff),
            _ => report(Finding::CmdlineValueUnclear),
        },
        // The kernel documents 0 and 1, nothing else.
        b"enforcing" | b"selinux" => match kernel_number(value) {
            Some(0) => report(Finding::CmdlineSelinuxOff),
            Some(1) => {}
            _ => report(Finding::CmdlineValueUnclear),
        },
        b"init" | b"rdinit" => report(if is_shell(value) {
            Finding::CmdlineShell
        } else if value == b"/init" {
            // Android documents `init=/init` for devices with system-as-root.
            Finding::CmdlineInit
        } else {
            Finding::CmdlineInitReplaced
        }),
        b"androidboot.verifiedbootstate" | b"androidboot.flash.locked" => {
            report(Finding::CmdlineStateClaim);
        }
        _ if key.starts_with(b"androidboot.vbmeta.") => report(Finding::CmdlineStateClaim),
        _ => report(Finding::CmdlineOther),
    }
}

fn unquote(mut word: &[u8]) -> &[u8] {
    while let [b'"', rest @ ..] = word {
        word = rest;
    }
    while let [rest @ .., b'"'] = word {
        word = rest;
    }
    word
}

/// Parameters with a device mapper table or with options for dm-verity.
const OPTION_LISTS: [&[u8]; 4] =
    [b"dm", b"dm-mod.create", b"systemd.verity_root_options", b"systemd.verity_usr_options"];

/// The value if the word is one of [`OPTION_LISTS`], so that its first option is seen as well.
/// Otherwise the whole word.
fn verity_options(word: &[u8]) -> &[u8] {
    let inner = unquote(word);
    OPTION_LISTS
        .iter()
        .find_map(|name| {
            let (key, rest) = inner.split_at_checked(name.len())?;
            rest.strip_prefix(b"=").filter(|_| is_option(key, name))
        })
        .unwrap_or(word)
}

/// Compares in any case, because dm-verity is assumed to ignore it, and with a hyphen taken as an
/// underscore: systemd writes the options with hyphens, and the kernel reads names so.
fn is_option(text: &[u8], known: &[u8]) -> bool {
    let plain = |byte: u8| if byte == b'-' { b'_' } else { byte.to_ascii_lowercase() };
    text.len() == known.len() && text.iter().zip(known).all(|(a, b)| plain(*a) == plain(*b))
}

/// A number as the kernel reads it: `0x` for hexadecimal, a leading 0 for octal. `None` if it is no
/// number, or one that does not fit into the 32 bits of a small kernel. A kernel that cannot read
/// the number keeps its default, which can be permissive for `enforcing`.
fn kernel_number(value: &[u8]) -> Option<u32> {
    let (digits, radix) = match value {
        [b'0', b'x' | b'X', digits @ ..] => (digits, 16),
        [b'0', digits @ ..] if !digits.is_empty() => (digits, 8),
        _ => (value, 10),
    };
    if digits.is_empty() {
        return None;
    }
    let mut number: u32 = 0;
    for byte in digits {
        let digit = char::from(*byte).to_digit(radix)?;
        number = number.checked_mul(radix)?.checked_add(digit)?;
    }
    Some(number)
}

fn is_shell(path: &[u8]) -> bool {
    let program = path.rsplit(|b| *b == b'/').next().unwrap_or(path);
    SHELLS.contains(&program)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn found(text: &[u8]) -> Vec<(Finding, usize)> {
        let mut found = Vec::new();
        judge(text, |finding, offset| found.push((finding, offset)));
        found
    }

    fn only(text: &[u8]) -> Option<Finding> {
        let found = found(text);
        assert!(found.len() < 2, "{found:?}");
        found.first().map(|(finding, _)| *finding)
    }

    #[test]
    fn offsets_point_to_the_word() {
        assert_eq!(
            found(b"quiet  init=/bin/sh\tselinux=0"),
            [
                (Finding::CmdlineOther, 0),
                (Finding::CmdlineShell, 7),
                (Finding::CmdlineSelinuxOff, 20),
            ]
        );
        assert!(found(b"").is_empty());
        assert!(found(b"  ").is_empty());
        assert_eq!(found(b"a\0b").len(), 2);
    }

    #[test]
    fn verity_options_inside_quotes_and_tables() {
        assert_eq!(
            found(br#"dm="1 vroot ignore_corruption""#),
            [
                (Finding::CmdlineOther, 0),
                (Finding::CmdlineOther, 6),
                (Finding::CmdlineVerityWeak, 12),
            ]
        );
        assert_eq!(
            only(b"dm-mod.create=vroot,ignore_corruption;x"),
            Some(Finding::CmdlineVerityWeak)
        );
        assert_eq!(only(b"check_at_most_once"), Some(Finding::CmdlineCheckOnce));
        assert_eq!(only(b"restart_on_corruption"), Some(Finding::CmdlineOther));
        assert_eq!(only(b"Ignore_Corruption"), Some(Finding::CmdlineVerityWeak));
        assert_eq!(only(b"\"CHECK_AT_MOST_ONCE\""), Some(Finding::CmdlineCheckOnce));
    }

    #[test]
    fn verity_options_behind_an_equals_sign() {
        let weak = Some(Finding::CmdlineVerityWeak);
        let once = Some(Finding::CmdlineCheckOnce);
        for (text, finding) in [
            ("systemd.verity_root_options=ignore-corruption", weak),
            ("systemd.verity_usr_options=\"check-at-most-once\"", once),
            ("\"systemd.verity-root-options=x,Ignore-Corruption\"", weak),
            ("dm_mod.create=ignore_corruption", weak),
            ("Ignore-Corruption", weak),
            ("note=ignore_corruption", Some(Finding::CmdlineOther)),
            ("dmx=ignore_corruption", Some(Finding::CmdlineOther)),
            ("systemd.verity_root_options=", Some(Finding::CmdlineOther)),
            ("dm", Some(Finding::CmdlineOther)),
        ] {
            assert_eq!(only(text.as_bytes()), finding, "{text}");
        }
    }

    #[test]
    fn quotes_that_are_not_closed() {
        let open = Finding::CmdlineQuoteOpen;
        assert_eq!(
            found(b"dm=\"1 ignore_corruption"),
            [(Finding::CmdlineOther, 0), (Finding::CmdlineVerityWeak, 6), (open, 3)]
        );
        // The third quote opens again. Its place is the one that counts.
        assert_eq!(found(b"a=\"b\"\""), [(Finding::CmdlineOther, 0), (open, 5)]);
        assert_eq!(only(b"a=\"b\""), Some(Finding::CmdlineOther));
        assert_eq!(only(b"a=''b'"), Some(Finding::CmdlineOther));
        // A quote behind a NUL closes nothing in front of it.
        assert_eq!(
            found(b"a=\"\0b\""),
            [(Finding::CmdlineOther, 0), (Finding::CmdlineOther, 4), (open, 2), (open, 5)]
        );
    }

    #[test]
    fn verity_mode_values() {
        for (value, finding) in [
            ("enforcing", Finding::CmdlineVerityFixed),
            ("eio", Finding::CmdlineVerityFixed),
            ("panicking", Finding::CmdlineVerityFixed),
            ("logging", Finding::CmdlineVerityWeak),
            ("disabled", Finding::CmdlineVerityWeak),
            ("\"logging\"", Finding::CmdlineVerityWeak),
            ("Logging", Finding::CmdlineValueUnclear),
            ("restart", Finding::CmdlineValueUnclear),
            ("", Finding::CmdlineValueUnclear),
        ] {
            let text = std::format!("androidboot.veritymode={value}");
            assert_eq!(only(text.as_bytes()), Some(finding), "{value}");
        }
    }

    #[test]
    fn selinux_values() {
        for (text, finding) in [
            ("androidboot.selinux=enforcing", None),
            ("androidboot.selinux=permissive", Some(Finding::CmdlineSelinuxOff)),
            ("androidboot.selinux=off", Some(Finding::CmdlineValueUnclear)),
            ("enforcing=1", None),
            ("enforcing=01", None),
            ("selinux=0x1", None),
            ("selinux=2", Some(Finding::CmdlineValueUnclear)),
            ("enforcing=0x10", Some(Finding::CmdlineValueUnclear)),
            ("enforcing=010", Some(Finding::CmdlineValueUnclear)),
            ("enforcing=4294967295", Some(Finding::CmdlineValueUnclear)),
            ("enforcing=08", Some(Finding::CmdlineValueUnclear)),
            ("enforcing=4294967296", Some(Finding::CmdlineValueUnclear)),
            ("enforcing=0x1g", Some(Finding::CmdlineValueUnclear)),
            ("enforcing=0", Some(Finding::CmdlineSelinuxOff)),
            ("enforcing=00", Some(Finding::CmdlineSelinuxOff)),
            ("selinux=0x0", Some(Finding::CmdlineSelinuxOff)),
            ("selinux=0x", Some(Finding::CmdlineValueUnclear)),
            ("selinux=", Some(Finding::CmdlineValueUnclear)),
            ("selinux=no", Some(Finding::CmdlineValueUnclear)),
            ("selinux", Some(Finding::CmdlineOther)),
        ] {
            assert_eq!(only(text.as_bytes()), finding, "{text}");
        }
    }

    #[test]
    fn first_process_and_boot_state() {
        for (text, finding) in [
            ("init=/bin/sh", Finding::CmdlineShell),
            ("rdinit=busybox", Finding::CmdlineShell),
            ("init=/sbin/sulogin", Finding::CmdlineShell),
            ("init=/bin/hush", Finding::CmdlineShell),
            ("init=/init", Finding::CmdlineInit),
            ("init=\"/init\"", Finding::CmdlineInit),
            ("rdinit=/init", Finding::CmdlineInit),
            ("init=/sbin/init", Finding::CmdlineInitReplaced),
            ("init=/system/bin/toolbox", Finding::CmdlineInitReplaced),
            ("init=/bin/sh/", Finding::CmdlineInitReplaced),
            ("init=", Finding::CmdlineInitReplaced),
            ("androidboot.verifiedbootstate=green", Finding::CmdlineStateClaim),
            ("androidboot.flash.locked=1", Finding::CmdlineStateClaim),
            ("androidboot.vbmeta.device_state=locked", Finding::CmdlineStateClaim),
            ("androidboot.hardware=x", Finding::CmdlineOther),
        ] {
            assert_eq!(only(text.as_bytes()), Some(finding), "{text}");
        }
    }
}
