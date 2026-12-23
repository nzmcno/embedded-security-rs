//! Sources of apt, in both forms.

mod common;

use common::check_one;
use embedded_sec_package_source_audit::Format::{AptList, AptSources};

/// Lines around a key, divided so that tools do not take them for a real one.
const BEGIN: &str = concat!("-----BEGIN ", "PGP PUBLIC KEY BLOCK-----");
const END: &str = concat!("-----END ", "PGP PUBLIC KEY BLOCK-----");
const BEGIN_PRIVATE: &str = concat!("-----BEGIN ", "PGP PRIVATE KEY BLOCK-----");

#[test]
fn options_in_one_line() {
    for (option, expected) in [
        ("", ""),
        ("arch=amd64,arm64 lang=en", ""),
        ("arch+=arm64 by-hash=force", ""),
        ("trusted=yes", "0:1 high SOURCE-TRUSTED"),
        ("trusted=Yes", "0:1 high SOURCE-TRUSTED"),
        ("trusted=enable", "0:1 high SOURCE-TRUSTED"),
        ("trusted=\"yes\"", "0:1 high SOURCE-TRUSTED"),
        ("trusted='no'", "0:1 medium VALUE-UNCLEAR"),
        ("trusted=no", ""),
        ("trusted=maybe", "0:1 medium VALUE-UNCLEAR"),
        ("Trusted=yes", "0:1 medium OPTION-MISSPELT"),
        ("allow-insecure=yes", "0:1 medium INSECURE-ALLOWED"),
        ("allow-weak=1", "0:1 medium WEAK-ALLOWED"),
        (
            "allow-downgrade-to-insecure=true",
            "0:1 medium DOWNGRADE-ALLOWED",
        ),
        ("check-valid-until=no", "0:1 low EXPIRY"),
        ("check-date=off", "0:1 low EXPIRY"),
        ("check-date=yes", ""),
        ("signedby=/own.gpg", "0:1 medium OPTION-MISSPELT"),
        ("own=1", "0:1 low OPTION-UNKNOWN"),
        ("nonsense", "0:1 medium LINE-BROKEN"),
    ] {
        let text =
            format!("deb [ signed-by=/k.gpg {option} ] https://example.org/debian stable main");
        assert_eq!(check_one(AptList, &text).join(", "), expected, "{option}");
    }
}

#[test]
fn keys_in_one_line() {
    let fingerprint = "0123456789ABCDEF0123456789ABCDEF01234567";
    for (option, expected) in [
        ("arch=amd64", "0:1 info SHARED-KEYRING"),
        ("signed-by=", "0:1 info SHARED-KEYRING"),
        ("signed-by=/a.gpg,/b.gpg", ""),
        ("signed-by=/tmp/a.gpg", "0:1 high WRITABLE-PLACE"),
        ("signed-by=/home/own/a.gpg", "0:1 medium USER-PLACE"),
        (
            &format!("signed-by={fingerprint}!"),
            "0:1 low FINGERPRINT",
        ),
        (
            "signed-by=a.gpg",
            "0:1 medium VALUE-UNCLEAR, 0:1 info SHARED-KEYRING",
        ),
    ] {
        let text = format!("deb-src [{option}] https://example.org/debian stable main");
        assert_eq!(check_one(AptList, &text).join(", "), expected, "{option}");
    }
}

#[test]
fn addresses_and_places() {
    for (line, expected) in [
        (
            "deb http://example.org/a s m # deb [trusted=yes] x",
            "0:1 low PLAIN-TRANSPORT, 0:1 info SHARED-KEYRING",
        ),
        (
            "deb [trusted=yes] http://example.org/a ./",
            "0:1 low PLAIN-TRANSPORT, 0:1 high SOURCE-TRUSTED",
        ),
        (
            "deb [trusted=yes] \"https://example.org/a\" ./",
            "0:1 medium LINE-BROKEN, 0:1 high SOURCE-TRUSTED",
        ),
        (
            "deb [trusted=yes] file:/srv/a ./",
            "0:1 info LOCAL-SOURCE, 0:1 low SOURCE-TRUSTED",
        ),
        (
            "deb [trusted=yes] copy:/tmp/a ./",
            "0:1 info LOCAL-SOURCE, 0:1 high SOURCE-TRUSTED",
        ),
        (
            "deb [trusted=yes] cdrom:[Disc 1 of 2]/ s m",
            "0:1 info LOCAL-SOURCE, 0:1 medium SOURCE-TRUSTED",
        ),
        (
            "deb [trusted=yes] mirror+file:/etc/mirrors s m",
            "0:1 info MIRROR-LIST, 0:1 high SOURCE-TRUSTED",
        ),
        (
            "deb [signed-by=/k.gpg] https://own:word@example.org/a s m",
            "0:1 medium CREDENTIALS",
        ),
        (
            "deb [signed-by=/k.gpg] https://own@example.org/a s m",
            "0:1 low CREDENTIALS",
        ),
    ] {
        assert_eq!(check_one(AptList, line).join(", "), expected, "{line}");
    }
}

#[test]
fn broken_lines() {
    let with_source = ["0:1 info SHARED-KEYRING", "0:1 medium LINE-BROKEN"];
    for line in [
        "deb https://example.org/a",
        "deb https://example.org/a s",
        "deb https://example.org/a ./ m",
    ] {
        assert_eq!(check_one(AptList, line), with_source, "{line}");
    }
    let without = ["0:1 medium LINE-BROKEN", "all low NO-SOURCE"];
    for line in [
        "deb",
        "deb [trusted=yes https://example.org/a s m",
        "deb nonsense s m",
        "Deb https://example.org/a s m",
        "rpm https://example.org/a s m",
    ] {
        assert_eq!(check_one(AptList, line), without, "{line}");
    }
    assert_eq!(check_one(AptList, "# only a comment"), ["all low NO-SOURCE"]);
}

#[test]
fn once_for_each_file() {
    let text = "deb http://example.org/a s m\ndeb http://example.org/a t m\n";
    assert_eq!(
        check_one(AptList, text),
        ["0:1 low PLAIN-TRANSPORT", "0:1 info SHARED-KEYRING"]
    );
}

#[test]
fn the_same_source_twice() {
    let text = "deb [trusted=yes] https://example.org/a s m\n\
                deb [signed-by=/k.gpg] http://example.org/a/ s n\n\
                deb [signed-by=/k.gpg] https://example.org/a t m\n";
    assert_eq!(
        check_one(AptList, text),
        [
            "0:1 high SOURCE-TRUSTED",
            "0:2 low PLAIN-TRANSPORT",
            "0:2 medium CONTRADICTION -> 0:1",
        ]
    );
}

/// A stanza of five lines without a finding, and more lines after them.
fn stanza(more: &str) -> Vec<String> {
    check_one(
        AptSources,
        &format!(
            "Types: deb deb-src\nURIs: https://example.org/debian\nSuites: s s-updates\n\
             Components: main contrib\nSigned-By: /usr/share/keyrings/own.gpg\n{more}"
        ),
    )
}

#[test]
fn fields() {
    for (more, expected) in [
        ("", ""),
        ("Trusted: yes", "0:6 high SOURCE-TRUSTED"),
        ("trusted:YES", "0:6 high SOURCE-TRUSTED"),
        ("Trusted:\n yes", "0:7 high SOURCE-TRUSTED"),
        ("Trusted: no\n yes", "0:7 high SOURCE-TRUSTED"),
        ("Trusted: no\nTrusted: yes", "0:7 high SOURCE-TRUSTED"),
        ("Trusted: maybe", "0:6 medium VALUE-UNCLEAR"),
        ("Trusted: \"yes\"", "0:6 high SOURCE-TRUSTED"),
        ("Enabled: \"no\"", "0:6 low VALUE-UNCLEAR"),
        ("# Trusted: yes", ""),
        ("Allow-Insecure: yes", "0:6 medium INSECURE-ALLOWED"),
        ("Check-Valid-Until: no", "0:6 low EXPIRY"),
        ("Architectures-Add: arm64\nBy-Hash: yes", ""),
        ("Architectures:\n amd64\n# comment\n arm64", ""),
        ("X-Own: a\n b", ""),
        ("Own: a\n b", "0:6 low OPTION-UNKNOWN"),
        ("Alow-Insecure: yes", "0:6 medium OPTION-MISSPELT"),
        ("nonsense", "0:6 medium LINE-BROKEN"),
        (": a", "0:6 medium LINE-BROKEN"),
        ("Types: rpm", "0:6 medium LINE-BROKEN"),
        ("Enabled: yes", ""),
        ("Enabled: No", "0:6 low VALUE-UNCLEAR"),
        ("Enabled: no", "0:1 info SOURCE-DISABLED, all low NO-SOURCE"),
        (
            "Enabled: no\nTrusted: yes\nURIs: https://own:word@example.org/a",
            "0:1 info SOURCE-DISABLED, 0:8 medium CREDENTIALS, all low NO-SOURCE",
        ),
    ] {
        assert_eq!(stanza(more).join(", "), expected, "{more:?}");
    }
}

#[test]
fn stanzas_are_divided_by_empty_lines() {
    let second = "\n\n# Another one\nTypes: deb\nURIs: https://example.org/b\nSuites: ./\n\
                  Trusted: yes\n";
    assert_eq!(stanza(second), ["0:12 high SOURCE-TRUSTED"]);
    // The line with a blank looks empty. The rest is judged as a stanza of its own.
    assert_eq!(
        stanza(" \nTrusted: yes\n"),
        ["0:6 medium LINE-BROKEN", "0:7 medium LINE-BROKEN"]
    );
}

#[test]
fn keys_in_the_text() {
    let check = |key: &str| {
        check_one(
            AptSources,
            &format!(
                "Types: deb\nURIs: https://example.org/a\nSuites: ./\nSigned-By:\n{key}"
            ),
        )
        .join(", ")
    };
    let content = " .\n c3ludGhldGljIGtleQ==\n";
    assert_eq!(check(&format!(" {BEGIN}\n{content} {END}\n")), "");
    let unclear = "0:1 medium VALUE-UNCLEAR";
    assert_eq!(check(&format!(" {BEGIN}\n{content}")), unclear);
    assert_eq!(check(&format!(" {BEGIN}\n {END}\n")), unclear);
    assert_eq!(
        check(&format!(" {BEGIN_PRIVATE}\n{content}")),
        format!("0:5 high CREDENTIALS, {unclear}")
    );
    assert_eq!(check(""), "0:1 info SHARED-KEYRING");
}

#[test]
fn incomplete_stanzas() {
    let shared = "0:1 info SHARED-KEYRING";
    let broken = "0:1 medium LINE-BROKEN";
    for (text, expected) in [
        (
            "URIs: https://example.org/a\nSuites: ./",
            [broken, shared],
        ),
        (
            "Suites: s\nTypes: deb\nURIs: https://example.org/a",
            [broken, shared],
        ),
        ("Types: deb\nSuites: ./", [broken, "all low NO-SOURCE"]),
        (" Types: deb", [broken, "all low NO-SOURCE"]),
    ] {
        assert_eq!(check_one(AptSources, text), expected, "{text:?}");
    }
}
