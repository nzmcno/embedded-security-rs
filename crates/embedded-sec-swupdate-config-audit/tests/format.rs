//! Encodings, syntax, names, links, includes, forms of values and versions.

mod common;

use common::{
    at, config_after, config_at, description_at, in_config, in_description, setup, CMS, CONFIG,
    DESCRIPTION, OPEN,
};
use embedded_sec_swupdate_config_audit::Signatures;

#[test]
fn quiet_texts() {
    assert_eq!(in_config(CONFIG, CMS), "info REVOCATION-LIST-NEEDED 5");
    assert_eq!(config_at(&[]), "");
    assert_eq!(in_description(DESCRIPTION, CMS), "");
}

#[test]
fn other_formats() {
    for text in ["\u{FEFF}<software/>", "<?xml version='1.0'?>", "a\0b"] {
        assert_eq!(in_description(text, CMS), "high FORMAT 0");
        assert_eq!(in_config(text, CMS), "high FORMAT 0");
    }
    let marked = format!("\u{FEFF}{DESCRIPTION}");
    assert_eq!(in_description(&marked, CMS), "high BYTE-ORDER-MARK 1");
}

#[test]
fn empty_texts() {
    assert_eq!(in_description("", CMS), "high SOFTWARE-MISSING 0");
    assert_eq!(
        in_config("", CMS),
        format!(
            "high GLOBALS-MISSING 0, high SETTING-MISSING(public-key-file) 0, \
             low SIGNERS-NOT-LIMITED 0, medium NO-REVOCATION-CHECK 0, {OPEN}, \
             medium OLDER-IMAGES 0"
        )
    );
}

#[test]
fn json_and_libconfig_agree() {
    let json = r##"{ "software": {
        "version": "2.1.0",
        "hardware-compatibility": [ "#RE:1.0" ],
        "images": [
            { "filename": "a", "type": "raw", "device": "/dev/a" },
            { "filename": "b", "type": "raw", "sha\u0032\u0035\u0036": "00" }
        ]
    } }"##;
    let libconfig = r##"  software : {
        version = "2.1.0"
        hardware-compatibility : [ "#RE:" "1.0" ];
        images : (
            { filename = "a", type = "raw", device = "/dev/a" },
            { filename = "b"; type = "raw"; sha256 = "0" /* "1" */ "0" }
        );
    }"##;
    let expected = "low HARDWARE-PATTERN(hardware-compatibility) 3, high HASH-MISSING 5, \
                    high HASH-INVALID(sha256) 6, medium ONE-COPY 5";
    assert_eq!(in_description(json, CMS), expected);
    assert_eq!(in_description(libconfig, CMS), expected);
    // The configuration is never JSON.
    assert!(in_config("{\"globals\": {}}", CMS).starts_with("high SYNTAX 1"));
}

#[test]
fn secrets_and_misleading_characters_in_comments() {
    assert_eq!(
        config_after("# https://user:word@example.com/ \u{202E}\n// x?pin-value=1"),
        "medium MISLEADING-CHAR 10, medium PASSWORD-IN-URL 10, medium PIN-IN-TEXT 11"
    );
}

#[test]
fn syntax() {
    assert_eq!(config_at(&[(9, "}; }")]), "high SYNTAX 9");
    // The rest is judged in spite of the error.
    assert_eq!(
        description_at(&[(3, "version \"2.1.0\";"), (12, "")]),
        "high SYNTAX 3, high HASH-MISSING 8"
    );
    assert_eq!(description_at(&[(26, "")]), "high SYNTAX 27");
}

#[test]
fn names() {
    assert_eq!(
        config_at(&[(7, "no-downgradng = \"2.0\";")]),
        "medium NAME-UNKNOWN 7, medium OLDER-IMAGES 0"
    );
    assert_eq!(
        description_at(&[(12, "SHA256 = \"00\";")]),
        "medium NAME-UNKNOWN 12, high HASH-MISSING 8"
    );
    // The last value counts.
    assert_eq!(
        config_at(&[(8, "no-downgrading = \"0\";")]),
        "high NAME-REPEATED 8, medium OLDER-IMAGES 8"
    );
    // Also if it is empty, which counts like a missing one.
    assert_eq!(
        config_at(&[(8, "no-downgrading = \"\";")]),
        "high NAME-REPEATED 8, low SETTING-EMPTY(no-downgrading) 8, medium OLDER-IMAGES 0"
    );
    assert_eq!(
        description_at(&[(16, "copy-1 = {")]),
        "high NAME-REPEATED 16"
    );
    assert_eq!(description_at(&[(7, "copy-1.0 = {")]), "medium NAME-WITH-DOT 7");
    assert_eq!(config_after("public-key-file = \"x\";"), "medium NAME-UNKNOWN 10");
}

#[test]
fn sections() {
    for text in ["global = { };", "globals2 = ( );", "webserver = ( );", "update-types = { };"] {
        assert_eq!(config_after(text), "medium SECTION-UNKNOWN 10", "{text}");
    }
    let free = "identify = ( { name = \"a\"; value = \"b\"; } );\n\
                logcolors = { error = \"red\"; };\nversions = { x = 1; };";
    assert_eq!(config_after(free), "");
    // Known only in another place, or as another form.
    assert_eq!(config_at(&[(8, "url = \"https://a\";")]), "medium NAME-UNKNOWN 8");
    assert_eq!(
        config_at(&[(8, "bootloader = { name = \"uboot\"; };")]),
        "medium VALUE-INVALID(bootloader) 8"
    );
    assert_eq!(
        in_description("software = ( );", CMS),
        "medium SECTION-UNKNOWN 1, high SOFTWARE-MISSING 0"
    );
    assert_eq!(
        in_description(&format!("other = 1;\n{DESCRIPTION}"), CMS),
        "medium NAME-UNKNOWN 1"
    );
}

/// The parts of a list with a wrong name are looked at all the same.
#[test]
fn a_list_with_a_wrong_name() {
    assert_eq!(
        description_at(&[(5, "image = ( { filename = \"a\"; other = 1; }, { x = 1; } );")]),
        "medium SECTION-UNKNOWN 5, high HASH-MISSING 5"
    );
    assert_eq!(
        description_at(&[(4, "hardware-compatability = [ \"1.0\" ];")]),
        "medium SECTION-UNKNOWN 4, medium HARDWARE-NOT-LIMITED 8"
    );
    // A group where the list belongs.
    assert_eq!(
        description_at(&[(5, "files = { filename = \"a\"; };")]),
        "medium SECTION-UNKNOWN 5"
    );
}

#[test]
fn links() {
    // The whole part, a list, and single attributes.
    assert_eq!(
        description_at(&[(12, "ref = \"#./x\";")]),
        "medium LINK 12"
    );
    assert_eq!(
        description_at(&[(12, "sha256 = { ref = \"#./x\"; };")]),
        "medium LINK 12"
    );
    assert_eq!(
        description_at(&[
            (3, "version = { ref = \"#./x\"; };"),
            (4, "hardware-compatibility = { ref = \"#./y\"; };"),
        ]),
        "medium LINK 3 x2"
    );
    assert_eq!(
        in_description(
            "software = { version = \"1\"; hardware-compatibility = [ \"1\" ];\n\
             a = { images = { ref = \"#./x\"; }; b = { ref = \"#./a\"; }; }; };",
            CMS
        ),
        "medium LINK 2 x2"
    );
    // The list may stand next to the link.
    let list = "list = ( { filename = \"a\"; } );";
    assert_eq!(
        description_at(&[(5, &format!("files = {{ ref = \"#./list\"; {list} }};"))]),
        "high HASH-MISSING 5, medium LINK 5"
    );
    assert_eq!(
        description_at(&[(5, &format!("files = {{ {list} ref = \"#./list\"; }};"))]),
        "high HASH-MISSING 5, medium LINK 5"
    );
    // Groups that are no links.
    assert_eq!(
        description_at(&[(12, "sha256 = { reference = \"#./x\"; };")]),
        "high HASH-INVALID(sha256) 12"
    );
    assert_eq!(
        description_at(&[(3, "version = { ref = \"x\"; };")]),
        "medium VALUE-INVALID(version) 3"
    );
    // An own property may have this name.
    assert_eq!(
        description_at(&[(12, "ref = \"x\"; properties = { ref = \"y\"; };")]),
        "medium NAME-UNKNOWN 12, high HASH-MISSING 8"
    );
}

#[test]
fn includes_and_escapes() {
    assert_eq!(config_after("@include \"other.cfg\""), "medium INCLUDE 10");
    assert_eq!(description_at(&[(5, "@include \"x\"")]), "high INCLUDE 5");
    assert_eq!(
        config_at(&[(4, r#"forced-signer-name = "a\.b";"#)]),
        "medium ESCAPE-UNKNOWN 4"
    );
}

#[test]
fn variables_of_the_build_system() {
    assert_eq!(
        description_at(&[
            (3, "version = \"@@DISTRO_VERSION@@\";"),
            (12, "sha256 = \"$swupdate_get_sha256(rootfs.ext4)\";"),
            (21, "sha256 = @@HASH@@;"),
        ]),
        "medium PLACEHOLDER 3 x3"
    );
    assert_eq!(
        config_at(&[(7, "no-downgrading = \"@@OLDEST@@\";")]),
        "medium PLACEHOLDER 7"
    );
}

#[test]
fn limits_of_this_crate() {
    let deep = format!("x = {}{};", "( ".repeat(20), " )".repeat(20));
    assert_eq!(config_after(&deep), "medium SECTION-UNKNOWN 10, high TOO-DEEP 10");
    let many: String = (0..130).map(|index| format!("n{index} = 1; ")).collect();
    // `globals` and `versions` are names, too.
    assert_eq!(
        config_after(&format!("versions = {{ {many} }};")),
        "medium TOO-MANY-NAMES 10"
    );
}

#[test]
fn forms_of_values() {
    for (line, text, expected) in [
        // SWUpdate ignores a value of the wrong type, so the protection is missing.
        (
            3,
            "public-key-file = 1;",
            "high VALUE-INVALID(public-key-file) 3, high SETTING-MISSING(public-key-file) 0",
        ),
        (
            6,
            "crl-check-all = \"true\";",
            "medium VALUE-INVALID(crl-check-all) 6, low REVOCATION-PARTIAL 5",
        ),
        // No quotes.
        (
            7,
            "no-downgrading = 2.0;",
            "medium VALUE-INVALID(no-downgrading) 7, medium OLDER-IMAGES 0",
        ),
        (4, "forced-signer-name = 1;", "medium VALUE-INVALID(forced-signer-name) 4, \
            low SIGNERS-NOT-LIMITED 0"),
        (5, "crl-path = [ \"/data/crl.pem\" ];", "medium VALUE-INVALID(crl-path) 5, \
            medium NO-REVOCATION-CHECK 0"),
        (
            2,
            "{ ctrl-socket-mode = 432; progress-socket-mode = \"0660\";",
            "medium VALUE-INVALID(ctrl-socket-mode) 2, \
             medium CONTROL-SOCKET-OPEN(ctrl-socket-mode) 0",
        ),
        // The text is there, but cannot be understood.
        (7, "no-downgrading = \"v2\";", "medium VALUE-INVALID(no-downgrading) 7"),
        (
            7,
            "no-downgrading = \"\";",
            "low SETTING-EMPTY(no-downgrading) 7, medium OLDER-IMAGES 0",
        ),
        (8, "bootloader = \"u-boot\";", "medium VALUE-UNKNOWN(bootloader) 8"),
        (8, "reboot = false;", "medium VALUE-INVALID(reboot) 8"),
        (8, "reboot = \"off\";", "medium VALUE-UNKNOWN(reboot) 8"),
        (8, "select = \"stable\";", "medium VALUE-INVALID(select) 8"),
    ] {
        assert_eq!(config_at(&[(line, text)]), expected, "{text}");
    }
    // The last value counts, also if it is a wrong one.
    assert_eq!(
        config_at(&[(8, "no-downgrading = 3;")]),
        "high NAME-REPEATED 8, medium VALUE-INVALID(no-downgrading) 8, medium OLDER-IMAGES 0"
    );
    // A waiting time as text, and as a number that is ignored.
    let suricatta = |line: &str| {
        config_after(&format!("suricatta = {{ userid = 1; groupid = 1; {line} }};"))
    };
    assert_eq!(suricatta("retrywait = \"60\"; polldelay = \"60\";"), "");
    assert_eq!(suricatta("polldelay = 60; connection-timeout = 60;"), "");
    assert_eq!(suricatta("retrywait = 60;"), "low VALUE-INVALID(retrywait) 10");
    assert_eq!(suricatta("retrywait = \"1 h\";"), "low VALUE-INVALID(retrywait) 10");
    // The certificate is still checked.
    assert_eq!(suricatta("nocheckcert = 1;"), "medium VALUE-INVALID(nocheckcert) 10");
    assert_eq!(
        description_at(&[(4, "hardware-compatibility = [ 1.0 ];")]),
        "medium VALUE-INVALID(hardware-compatibility) 4"
    );
    assert_eq!(
        description_at(&[(4, "hardware-compatibility = \"1.0\";")]),
        "medium VALUE-INVALID(hardware-compatibility) 4"
    );
}

#[test]
fn versions() {
    // The settings for sockets and revocation lists came with 2026.12.
    let older = setup(Signatures::Cms, (2026, 5, 2));
    assert_eq!(
        in_config(CONFIG, older),
        format!(
            "medium SETTING-TOO-NEW(ctrl-socket-mode) 2, \
             medium SETTING-TOO-NEW(ctrl-socket-group) 2, \
             medium SETTING-TOO-NEW(progress-socket-mode) 2, \
             medium SETTING-TOO-NEW(progress-socket-group) 2, \
             medium SETTING-TOO-NEW(crl-path) 5, medium SETTING-TOO-NEW(crl-check-all) 6, \
             medium NO-REVOCATION-CHECK 0, {OPEN}"
        )
    );
    assert_eq!(
        in_description(DESCRIPTION, setup(Signatures::Cms, (2026, 12, 2))),
        "low VERSION-UNCHECKED 0"
    );
    assert_eq!(
        in_description(DESCRIPTION, setup(Signatures::Cms, (2019, 10, 0))),
        "low VERSION-UNCHECKED 0"
    );
    assert_eq!(in_description(DESCRIPTION, setup(Signatures::Cms, (2019, 11, 0))), "");
    let text = at(CONFIG, &[(2, "{"), (5, ""), (6, ""), (10, "update-types = ( );")]);
    assert_eq!(
        in_config(&text, setup(Signatures::Cms, (2025, 5, 0))),
        format!(
            "high SIGNER-NAME-BYPASS(forced-signer-name) 4, medium NO-REVOCATION-CHECK 0, \
             {OPEN}, medium SETTING-TOO-NEW(update-types) 10"
        )
    );
}

/// Some names came later in one group than in another one.
#[test]
fn versions_of_groups_and_names() {
    let found = |version, lines: &str| {
        let text = at(CONFIG, &[(2, "{"), (4, ""), (5, ""), (6, ""), (10, lines)]);
        let found = in_config(&text, setup(Signatures::Rsa, version));
        found.strip_prefix(OPEN).unwrap().trim_start_matches(", ").to_string()
    };
    let user = "userid = 1; groupid = 1;";
    for (version, lines, expected) in [
        ((2024, 5, 0), "nocheckcert = true;", "medium CERT-NOT-CHECKED(nocheckcert) 10"),
        ((2023, 12, 0), "nocheckcert = true;", "medium SETTING-TOO-NEW(nocheckcert) 10"),
        // The one release that reads a number.
        ((2023, 12, 0), "retrywait = 5;", ""),
        ((2023, 12, 0), "retrywait = \"5\";", "low VALUE-INVALID(retrywait) 10"),
        ((2022, 12, 0), "retrywait = 5;", "medium SETTING-TOO-NEW(retrywait) 10"),
        ((2024, 5, 0), "retrywait = 5;", "low VALUE-INVALID(retrywait) 10"),
    ] {
        let found = found(version, &format!("download = {{ {user} {lines} }};"));
        assert_eq!(found, expected, "{version:?} {lines}");
    }
    assert_eq!(
        found((2024, 5, 0), &format!("suricatta = {{ {user} nocheckcert = true; }};")),
        "medium SETTING-TOO-NEW(nocheckcert) 10"
    );
    // Whether SWUpdate reads the group or not, the secret stands there.
    assert_eq!(
        found((2026, 5, 2), "thingsboard = { targettoken = \"synthetic\"; };"),
        "medium SETTING-TOO-NEW(thingsboard) 10, low SECRET-IN-TEXT(targettoken) 10, \
         medium RUNS-AS-ROOT 10"
    );
}
