//! Words of a kernel command line that weaken verification.

use crate::finding::Finding;

/// Programs that give a command line to whoever is at the console.
const SHELLS: [&[u8]; 10] = [
    b"sh", b"ash", b"bash", b"busybox", b"dash", b"ksh", b"mksh", b"toolbox", b"toybox", b"zsh",
];

/// Judges every word and reports it with its offset in `text`.
///
/// Text behind a NUL is judged too, although libavb loses it. Quotes do not protect blanks here:
/// `dm="... ignore_corruption ..."` is one parameter for the kernel, and its options matter.
pub(crate) fn judge(text: &[u8], mut report: impl FnMut(Finding, usize)) {
    let mut offset: usize = 0;
    for word in text.split(|b| is_separator(*b)) {
        if !word.is_empty() {
            judge_word(word, |finding| report(finding, offset));
        }
        offset = offset.saturating_add(word.len()).saturating_add(1);
    }
}

/// What the kernel takes for a blank (0xA0 is one in its table), and NUL.
fn is_separator(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r' | 0xA0 | 0)
}

fn judge_word(word: &[u8], mut report: impl FnMut(Finding)) {
    // Options of a device mapper table, alone or between commas and semicolons.
    let mut weak_option = false;
    for option in word.split(|b| matches!(b, b',' | b';')) {
        let finding = match unquote(option) {
            b"ignore_corruption" => Finding::CmdlineVerityWeak,
            b"check_at_most_once" => Finding::CmdlineCheckOnce,
            _ => continue,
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
        b"enforcing" | b"selinux" => match is_zero(value) {
            Some(false) => {}
            Some(true) => report(Finding::CmdlineSelinuxOff),
            None => report(Finding::CmdlineValueUnclear),
        },
        b"init" | b"rdinit" => report(if is_shell(value) {
            Finding::CmdlineShell
        } else {
            Finding::CmdlineInit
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

/// Whether a number is 0 for the kernel, which reads `0x` as hexadecimal and a leading 0 as octal.
/// `None` if it is no number.
fn is_zero(value: &[u8]) -> Option<bool> {
    let hexadecimal = value.strip_prefix(b"0x").or_else(|| value.strip_prefix(b"0X"));
    let digits = hexadecimal.unwrap_or(value);
    let is_digit = |b: &u8| {
        if hexadecimal.is_some() {
            b.is_ascii_hexdigit()
        } else {
            b.is_ascii_digit()
        }
    };
    if digits.is_empty() || !digits.iter().all(is_digit) {
        return None;
    }
    Some(digits.iter().all(|b| *b == b'0'))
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
            ("enforcing=0x10", None),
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
            ("init=/init", Finding::CmdlineInit),
            ("init=/bin/sh/", Finding::CmdlineInit),
            ("androidboot.verifiedbootstate=green", Finding::CmdlineStateClaim),
            ("androidboot.flash.locked=1", Finding::CmdlineStateClaim),
            ("androidboot.vbmeta.device_state=locked", Finding::CmdlineStateClaim),
            ("androidboot.hardware=x", Finding::CmdlineOther),
        ] {
            assert_eq!(only(text.as_bytes()), Some(finding), "{text}");
        }
    }
}
