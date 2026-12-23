//! `sw-description`: files, hashes, handlers, scripts, encryption.

mod common;

use common::{at, description_at, in_description, setup, CMS, DESCRIPTION};
use embedded_sec_swupdate_config_audit::{Setup, Signatures};

const SHA: &str = "sha256 = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF\";";

/// Findings of an entry on line 5 of a list for all devices.
fn part(list: &str, entry: &str) -> String {
    description_at(&[(5, &format!("{list} = ( {{ {entry} }} );"))])
}

/// Every kind of part needs a hash.
#[test]
fn missing_hashes() {
    assert_eq!(description_at(&[(12, "")]), "high HASH-MISSING 8");
    assert_eq!(
        part("files", "filename = \"a\"; type = \"rawfile\"; path = \"/a\";"),
        "high HASH-MISSING 5"
    );
    assert_eq!(
        part("scripts", "filename = \"a.lua\"; type = \"lua\";"),
        "high HASH-MISSING 5, info SCRIPTS 5"
    );
    assert_eq!(
        part("files", "filename = \"a\"; type = \"remote\";"),
        "high HASH-MISSING 5, info REMOTE 5"
    );
    assert_eq!(
        part("files", "filename = \"a.zck.header\"; type = \"delta\";"),
        "high HASH-MISSING 5, info DELTA 5"
    );
    assert_eq!(
        part("files", "filename = \"a\"; type = \"bootloader\";"),
        "high HASH-MISSING 5"
    );
    // Lists where no file belongs.
    assert_eq!(part("vars", "name = \"a\"; filename = \"a\";"), "high HASH-MISSING 5");
    assert_eq!(part("bootenv", "name = \"a\"; filename = \"a\";"), "high HASH-MISSING 5");
    assert_eq!(
        part("partitions", "name = \"a\"; filename = \"a\";"),
        "high HASH-MISSING 5, low PARTITIONS 5"
    );
    // Hashes of a handler are something else.
    assert_eq!(
        part("files", "filename = \"a\"; type = \"raw\"; properties = { sha256 = \"0\"; };"),
        "high HASH-MISSING 5"
    );
    // Encryption is no replacement.
    assert_eq!(
        part("files", "filename = \"a\"; type = \"raw\"; encrypted = true;"),
        "high HASH-MISSING 5, low IV-MISSING 5"
    );
}

#[test]
fn hashes_without_required_signatures() {
    let text = at(DESCRIPTION, &[(12, ""), (21, "sha256 = \"\";")]);
    let rest = "HASH-MISSING 8";
    assert_eq!(
        in_description(&text, setup(Signatures::NotRequired, (2026, 12, 1))),
        format!("high SIGNATURES-NOT-REQUIRED 0, medium {rest}, medium HASH-INVALID(sha256) 21")
    );
    assert_eq!(
        in_description(&text, Setup::new(Signatures::Unknown)),
        format!("high SIGNATURES-NOT-STATED 0, high {rest}, high HASH-INVALID(sha256) 21")
    );
}

#[test]
fn hashes_that_cannot_be_right() {
    let digits = "0123456789abcdef".repeat(4);
    for value in ["\"\"", "\"abc\"", "1", "[ \"0\" ]"] {
        assert_eq!(
            description_at(&[(12, &format!("sha256 = {value};"))]),
            "high HASH-INVALID(sha256) 12",
            "{value}"
        );
    }
    for value in [format!("{digits}0"), format!(" {digits}"), format!("{}g", &digits[..63])] {
        assert_eq!(
            description_at(&[(12, &format!("sha256 = \"{value}\";"))]),
            "high HASH-INVALID(sha256) 12",
            "{value}"
        );
    }
    assert_eq!(description_at(&[(12, SHA)]), "");
}

#[test]
fn parts_without_a_file() {
    // These handlers need none.
    assert_eq!(part("scripts", "type = \"ubiswap\";"), "");
    assert_eq!(part("files", "type = \"copy\"; device = \"/dev/a\";"), "info COPIED 5");
    assert_eq!(part("partitions", "type = \"diskpart\"; device = \"/dev/a\";"), "low PARTITIONS 5");
    // It only checks, and changes no partition.
    assert_eq!(part("partitions", "type = \"uniqueuuid\";"), "");
    // It writes a file into a partition that exists.
    assert_eq!(
        part("files", "type = \"gptpart\"; device = \"/dev/a\"; volume = \"b\";"),
        "medium FILE-MISSING 5"
    );
    // A file is judged all the same.
    assert_eq!(
        part("scripts", "type = \"ubiswap\"; filename = \"a\";"),
        "high HASH-MISSING 5"
    );
    assert_eq!(part("files", "type = \"raw\";"), "medium FILE-MISSING 5");
    assert_eq!(
        part("files", "filename = \"\"; type = \"raw\";"),
        "low SETTING-EMPTY(filename) 5, medium FILE-MISSING 5"
    );
}

#[test]
fn handlers() {
    let file = format!("filename = \"a\"; {SHA}");
    for (kind, expected) in [
        ("type = \"archive\";", ""),
        ("type = \"gptpart\"; volume = \"b\";", ""),
        ("", "low TYPE-MISSING 5"),
        ("type = \"my-handler\";", "low HANDLER-UNKNOWN 5"),
        ("type = \"Raw\";", "low HANDLER-UNKNOWN 5"),
        ("type = \"shellscript\";", "low SHELL-SCRIPTS 5"),
        ("type = \"executor\";", "low EXECUTOR 5"),
        ("type = \"swuforward\";", "low FORWARDED 5"),
        ("type = \"raw\"; installed-directly = true;", "info STREAMED 5"),
        ("type = \"raw\"; hook = \"f\";", "low HOOKS 5"),
        ("type = \"raw\"; postinstall = \"f\"; preinstall = \"g\";", "low HOOKS 5"),
        ("type = \"raw\"; instaled-directly = true;", "medium NAME-UNKNOWN 5"),
        ("type = 1;", "medium VALUE-INVALID(type) 5"),
    ] {
        assert_eq!(part("files", &format!("{file} {kind}")), expected, "{kind}");
    }
    // Lua is the default for scripts.
    assert_eq!(part("scripts", &file), "low TYPE-MISSING 5, info SCRIPTS 5");
    // Reported once.
    let two = format!("{file} }}, {{ {file}");
    assert_eq!(part("files", &two), "low TYPE-MISSING 5 x2");
}

/// Functions of the embedded script can run for every kind of entry.
#[test]
fn hooks_in_other_lists() {
    let entry = "name = \"a\"; hook = \"f\";";
    assert_eq!(part("bootenv", entry), "low HOOKS 5");
    assert_eq!(part("vars", entry), "low HOOKS 5");
    assert_eq!(part("partitions", entry), "low HOOKS 5, low PARTITIONS 5");
}

#[test]
fn embedded_script() {
    assert_eq!(
        description_at(&[(5, "embedded-script = \"\nfunction f() end\n\";")]),
        "low EMBEDDED-SCRIPT 5"
    );
}

#[test]
fn encryption() {
    let encrypted = |rest: &str| {
        part(
            "files",
            &format!("filename = \"a\"; type = \"raw\"; {SHA} {rest}"),
        )
    };
    let ivt = "ivt = \"00112233445566778899aabbccddeeff\";";
    assert_eq!(encrypted(&format!("encrypted = true; {ivt}")), "");
    assert_eq!(encrypted("encrypted = \"aes-cbc\";"), "low IV-MISSING 5");
    assert_eq!(encrypted("encrypted = false;"), "");
    assert_eq!(
        encrypted("encrypted = true; ivt = \"0011\";"),
        "medium VALUE-INVALID(ivt) 5"
    );
    assert_eq!(
        encrypted(&format!("encrypted = true; {ivt} aes-key = \"0011\";")),
        "medium KEY-IN-TEXT(aes-key) 5"
    );
}

#[test]
fn versions_of_parts() {
    let versioned = |rest: &str| {
        part(
            "files",
            &format!("filename = \"a\"; type = \"raw\"; {SHA} {rest}"),
        )
    };
    let missing = "medium VERSION-CHECK-INCOMPLETE 5";
    assert_eq!(versioned("name = \"a\"; version = \"1\"; install-if-higher = true;"), "");
    assert_eq!(versioned("version = \"1\"; install-if-higher = true;"), missing);
    assert_eq!(versioned("name = \"a\"; install-if-different = true;"), missing);
    assert_eq!(versioned("install-if-higher = false;"), "");
    // The function may set both.
    assert_eq!(versioned("install-if-higher = true; hook = \"f\";"), "low HOOKS 5");
    // Any text will do for a comparison, but not for an order.
    let name = "name = \"a\"; version = \"abc\";";
    assert_eq!(versioned(&format!("{name} install-if-different = true;")), "");
    assert_eq!(
        versioned(&format!("{name} install-if-higher = true;")),
        "medium VALUE-INVALID(version) 5"
    );
    assert_eq!(
        in_description(
            &at(DESCRIPTION, &[(10, "type = \"raw\"; install-if-hash-different = true;")]),
            setup(Signatures::Cms, (2026, 5, 2))
        ),
        "medium SETTING-TOO-NEW(install-if-hash-different) 10"
    );
}

#[test]
fn nothing_to_install() {
    let head = "software = { version = \"1\"; hardware-compatibility = [ \"1\" ];";
    assert_eq!(in_description(&format!("{head} }};"), CMS), "low NO-PARTS 0");
    assert_eq!(
        in_description(&format!("{head} images = ( ); }};"), CMS),
        "low NO-PARTS 0"
    );
}
