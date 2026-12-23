//! `sw-description`: hardware, version, two copies, boot loader variables.

mod common;

use common::{at, description_at, in_description, CMS, DESCRIPTION};
use embedded_sec_swupdate_config_audit::{audit_description, FindingKind, Findings};

const IMAGE: &str = "filename = \"a\"; type = \"raw\"; \
    sha256 = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\";";

const HASH: &str = "sha256 = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\";";

/// A list with one image for a device.
fn image(device: &str) -> String {
    format!("images = ( {{ {IMAGE} device = \"{device}\"; }} );")
}

/// Findings of `software` with a version and a list of hardware on line 1.
fn software(lines: &str) -> String {
    let head = "software = { version = \"1\"; hardware-compatibility = [ \"1\" ];";
    in_description(&format!("{head}\n{lines}\n}};"), CMS)
}

const VARIABLE: &str = "bootenv = ( { name = \"rootpart\"; value = \"2\"; } );";

#[test]
fn hardware() {
    assert_eq!(description_at(&[(4, "")]), "medium HARDWARE-NOT-LIMITED 8");
    assert_eq!(
        description_at(&[(4, "hardware-compatibility = [ ];")]),
        "medium HARDWARE-NOT-LIMITED 8"
    );
    // For the collection, with both copies.
    assert_eq!(
        description_at(&[(4, ""), (5, ""), (25, "hardware-compatibility = [ \"1.0\" ]; };")]),
        ""
    );
    // For one copy only.
    assert_eq!(
        description_at(&[(4, ""), (15, "hardware-compatibility = [ \"1.0\" ]; };")]),
        "medium HARDWARE-NOT-LIMITED 17"
    );
    for (pattern, expected) in [
        ("#RE:^1[.][01]$", ""),
        ("#RE:1.0", "low HARDWARE-PATTERN(hardware-compatibility) 4"),
        ("#RE:^.*$", "medium HARDWARE-PATTERN(hardware-compatibility) 4"),
    ] {
        let text = format!("hardware-compatibility = [ \"{pattern}\" ];");
        assert_eq!(description_at(&[(4, &text)]), expected, "{pattern}");
    }
}

#[test]
fn version() {
    assert_eq!(description_at(&[(3, "")]), "low VERSION-MISSING(version) 0");
    assert_eq!(
        description_at(&[(3, "version = \"release 2\";")]),
        "low VALUE-INVALID(version) 3"
    );
    assert_eq!(description_at(&[(3, "version = \"2.1.0-rc1\";")]), "");
}

#[test]
fn one_copy() {
    // For all devices, for a board, and a collection with one mode.
    assert_eq!(software(&image("/dev/a")), "medium ONE-COPY 2");
    assert_eq!(
        software(&format!("board = {{\n{} }};", image("/dev/a"))),
        "medium ONE-COPY 3"
    );
    assert_eq!(
        software(&format!("stable = {{ copy-1 = {{\n{} {VARIABLE} }}; }};", image("/dev/a"))),
        "medium ONE-COPY 3"
    );
    // The handler writes to a second volume and switches.
    assert_eq!(
        software(&format!("{} scripts = ( {{ type = \"ubiswap\"; }} );", image("a"))),
        ""
    );
    // Single files are no copy of a system.
    assert_eq!(
        software(&format!("files = ( {{ {IMAGE} path = \"/data/a\"; }} );")),
        ""
    );
}

/// Two modes, each with an image and more, on lines 3 and 4.
fn modes(first: &str, second: &str) -> String {
    software(&format!("stable = {{\ncopy-1 = {{ {first} }};\ncopy-2 = {{ {second} }}; }};"))
}

#[test]
fn two_modes_with_the_same_target() {
    let first = format!("{} {VARIABLE}", image("/dev/a"));
    let second = format!("{} {VARIABLE}", image("/dev/b"));
    assert_eq!(modes(&first, &second), "");
    assert_eq!(modes(&first, &first), "medium SAME-TARGET 4");
    // Written in another way.
    let escaped = format!("{} {VARIABLE}", image("\\x2fdev/\" \"a"));
    assert_eq!(modes(&first, &escaped), "medium SAME-TARGET 4");
    // One more image goes to another place.
    let more = format!(
        "images = ( {{ {IMAGE} device = \"/dev/a\"; }}, \
         {{ {IMAGE} device = \"b\"; }} ); {VARIABLE}"
    );
    assert_eq!(modes(&first, &more), "");
    // Where a link leads is not known.
    let linked = format!(
        "images = ( {{ {IMAGE} device = {{ ref = \"#./x\"; }}; }} ); {VARIABLE}"
    );
    assert_eq!(modes(&first, &linked), "medium LINK 4");
}

#[test]
fn a_finding_names_the_other_mode() {
    let text = at(DESCRIPTION, &[(20, "device = \"/dev/mmcblk0p2\";")]);
    let findings: Findings<8> = audit_description(text.as_bytes(), CMS);
    let finding = findings.iter().next().unwrap();
    assert_eq!(finding.kind, FindingKind::SameTarget);
    assert_eq!((finding.line, finding.related), (Some(16), Some(7)));
    assert_eq!(findings.len(), 1);
}

#[test]
fn switching() {
    let first = image("/dev/a");
    let second = image("/dev/b");
    assert_eq!(modes(&first, &second), "low NO-SWITCH 3 x2");
    assert_eq!(modes(&format!("{first} {VARIABLE}"), &second), "low NO-SWITCH 4");
    // For all modes.
    let both = format!("stable = {{ a = {{ {first} }}; b = {{ {second} }}; }};");
    assert_eq!(software(&format!("{both}\n{VARIABLE}")), "");
    assert_eq!(software(&format!("{both}\nuboot = ( {{ name = \"a\"; }} );")), "");
    // The boot loader does not see `vars`.
    assert_eq!(
        software(&format!("{both}\nvars = ( {{ name = \"a\"; }} );")),
        "low NO-SWITCH 2 x2"
    );
}

#[test]
fn variables_that_end_the_test() {
    for (variable, is_found) in [
        ("name = \"ustate\"; value = \"0\";", true),
        ("name = \"ustate\"; value = 0;", true),
        ("name = \"ustate\";", true),
        ("name = \"ustate\"; value = \"1\";", false),
        ("name = \"upgrade_available\"; value = \"0\";", true),
        ("name = \"upgrade_available\"; value = \"1\";", false),
        ("name = \"bootlimit\"; value = \"\";", true),
        ("name = \"bootlimit\"; value = \"3\";", false),
        ("name = \"bootcount\"; value = \"0\";", false),
        ("name = \"ustate\"; value = \"0\"; namespace = \"fwu\";", false),
    ] {
        let expected = if is_found { "medium MARKED-GOOD 14" } else { "" };
        let text = format!("bootenv = ( {{ {variable} }} );");
        assert_eq!(description_at(&[(14, &text)]), expected, "{variable}");
    }
    assert_eq!(
        description_at(&[(14, "bootenv = ( { name = \"a\"; vaule = \"1\"; } );")]),
        "medium NAME-UNKNOWN 14"
    );
}

/// Only variables of the boot loader are kept in a namespace of their own.
#[test]
fn namespaces() {
    for list in ["bootenv", "uboot"] {
        let text = format!("{list} = ( {{ name = \"a\"; namespace = \"fwu\"; }} );");
        assert_eq!(description_at(&[(14, &text)]), "", "{list}");
    }
    assert_eq!(
        description_at(&[(12, &format!("{HASH} namespace = \"fwu\";"))]),
        "low SETTING-NO-EFFECT(namespace) 12"
    );
    assert_eq!(description_at(&[(5, "namespace-for-vars = \"fwu\";")]), "");
}

#[test]
fn markers() {
    for name in ["bootloader_transaction_marker", "bootloader_state_marker"] {
        assert_eq!(
            description_at(&[(5, &format!("{name} = false;"))]),
            format!("low MARKER-OFF({name}) 5")
        );
        assert_eq!(description_at(&[(5, &format!("{name} = true;"))]), "");
    }
}
