//! `swupdate.cfg`: who can sign, which versions are accepted, keys.

mod common;

use common::{at, config_after, config_at, in_config, setup, CMS, CONFIG, OPEN, SOCKETS};
use embedded_sec_swupdate_config_audit::{Setup, Signatures};

const NEWEST: (u16, u8, u8) = (2026, 12, 1);

#[test]
fn the_caller_states_whether_signatures_are_required() {
    let rest = "info REVOCATION-LIST-NEEDED 5";
    assert_eq!(in_config(CONFIG, setup(Signatures::Required, NEWEST)), rest);
    assert_eq!(
        in_config(CONFIG, setup(Signatures::Unknown, NEWEST)),
        format!("high SIGNATURES-NOT-STATED 0, {rest}")
    );
    // A key alone changes nothing.
    assert_eq!(
        in_config(CONFIG, setup(Signatures::NotRequired, NEWEST)),
        "high SIGNATURES-NOT-REQUIRED 0, medium KEY-UNUSED(public-key-file) 3"
    );
    let text = at(CONFIG, &[(3, "ca-path = \"/etc/ca.pem\";")]);
    assert_eq!(
        in_config(&text, setup(Signatures::NotRequired, NEWEST)),
        "high SIGNATURES-NOT-REQUIRED 0, medium KEY-UNUSED(ca-path) 3"
    );
}

/// Findings of [`CONFIG`] where nothing looks at certificates.
const UNUSED: &str = "medium SETTING-UNUSED(forced-signer-name) 4, \
    medium SETTING-UNUSED(crl-path) 5, medium SETTING-UNUSED(crl-check-all) 6";

/// A public RSA key has no name, purpose or revocation list, and GnuPG gets none.
#[test]
fn settings_for_certificates_only() {
    assert_eq!(in_config(CONFIG, setup(Signatures::Rsa, NEWEST)), UNUSED);
    let text = at(
        CONFIG,
        &[(3, "gpg-home-dir = \"/etc/gpg\"; gpgme-protocol = \"cms\"; digest-provider = \"GPG\";")],
    );
    assert_eq!(in_config(&text, setup(Signatures::Gpg, NEWEST)), UNUSED);
    let text = at(CONFIG, &[(4, "cert-purpose = \"codeSigning\";"), (5, ""), (6, "")]);
    assert_eq!(
        in_config(&text, setup(Signatures::Rsa, NEWEST)),
        "medium SETTING-UNUSED(cert-purpose) 4"
    );
}

/// SWUpdate does not start with it, also where nothing looks at certificates.
#[test]
fn an_unknown_purpose() {
    let text = at(CONFIG, &[(4, "cert-purpose = \"serverAuth\";"), (5, ""), (6, "")]);
    assert_eq!(
        in_config(&text, setup(Signatures::Rsa, NEWEST)),
        "medium SETTING-UNUSED(cert-purpose) 4, high VALUE-UNKNOWN(cert-purpose) 4"
    );
    assert_eq!(
        in_config(&text, setup(Signatures::NotRequired, NEWEST)),
        "high SIGNATURES-NOT-REQUIRED 0, medium KEY-UNUSED(public-key-file) 3, \
         high VALUE-UNKNOWN(cert-purpose) 4"
    );
}

/// The caller states certificates, and the text names a library without them.
#[test]
fn a_provider_that_contradicts_the_caller() {
    let rest = "info REVOCATION-LIST-NEEDED 5";
    for provider in ["opensslRSA", "mbedTLSRSA", "GPG"] {
        let text = at(CONFIG, &[(8, &format!("digest-provider = \"{provider}\";"))]);
        assert_eq!(in_config(&text, CMS), format!("{UNUSED}, {rest}"), "{provider}");
        // Without a version, SWUpdate may read the name of the library.
        let found = in_config(&text, Setup::new(Signatures::Required));
        assert!(found.starts_with(UNUSED), "{provider}");
    }
    for provider in ["opensslCMS", "pkcs#7WolfSSL"] {
        let text = at(CONFIG, &[(8, &format!("digest-provider = \"{provider}\";"))]);
        assert_eq!(in_config(&text, CMS), rest, "{provider}");
    }
}

#[test]
fn missing_keys() {
    let empty = format!("globals = {{ no-downgrading = \"1\"; {SOCKETS} }};");
    let certificates = "low SIGNERS-NOT-LIMITED 0, medium NO-REVOCATION-CHECK 0";
    assert_eq!(
        in_config(&empty, setup(Signatures::Rsa, NEWEST)),
        "high SETTING-MISSING(public-key-file) 0"
    );
    assert_eq!(
        in_config(&empty, setup(Signatures::Required, NEWEST)),
        format!("high SETTING-MISSING(public-key-file) 0, {certificates}")
    );
    assert_eq!(
        in_config(&empty, setup(Signatures::Gpg, NEWEST)),
        "high SETTING-MISSING(gpg-home-dir) 0, high SETTING-MISSING(gpgme-protocol) 0"
    );
    assert_eq!(
        in_config(&empty, setup(Signatures::NotRequired, NEWEST)),
        "high SIGNATURES-NOT-REQUIRED 0"
    );
}

/// Both settings fill the same place, and `ca-path` wins.
#[test]
fn either_of_two_names_for_the_key() {
    let ca = "ca-path = \"/etc/ca.pem\";";
    assert_eq!(config_at(&[(3, ca)]), "");
    let text = format!("globals = {{ no-downgrading = \"1\"; {ca} {SOCKETS} }};");
    assert_eq!(in_config(&text, setup(Signatures::Rsa, NEWEST)), "");
    assert_eq!(
        config_at(&[(8, ca)]),
        "medium SETTING-OVERRIDDEN(public-key-file) 3"
    );
    assert_eq!(
        config_at(&[(3, "")]),
        "high SETTING-MISSING(public-key-file) 0"
    );
    // Neither an empty one nor a number is a key.
    assert_eq!(
        config_at(&[(3, "ca-path = \"\";")]),
        "low SETTING-EMPTY(ca-path) 3, high SETTING-MISSING(public-key-file) 0"
    );
    assert_eq!(
        config_at(&[(3, "ca-path = 1;")]),
        "high VALUE-INVALID(ca-path) 3, high SETTING-MISSING(public-key-file) 0"
    );
}

/// The library that the text names decides which settings are needed.
#[test]
fn providers() {
    let required = setup(Signatures::Required, NEWEST);
    let gpg = "gpg-home-dir = \"/etc/gpg\"; gpgme-protocol = \"openpgp\";";
    let text = |provider: &str, rest: &str| {
        let line = format!("digest-provider = \"{provider}\"; {rest}");
        at(CONFIG, &[(4, ""), (5, ""), (6, ""), (8, &line)])
    };
    let missing = "high SETTING-MISSING(gpg-home-dir) 0, high SETTING-MISSING(gpgme-protocol) 0";
    assert_eq!(in_config(&text("GPG", ""), required), missing);
    assert_eq!(in_config(&text("GPG", gpg), required), "");
    assert_eq!(in_config(&text("opensslRSA", ""), required), "");
    // GnuPG settings do not choose GnuPG.
    let certificates = "low SIGNERS-NOT-LIMITED 0, medium NO-REVOCATION-CHECK 0";
    assert_eq!(in_config(&text("opensslCMS", gpg), required), certificates);
    let line = format!("digest-provider = \"opensslCMS\"; {gpg}");
    let no_key = at(CONFIG, &[(3, &line)]);
    assert!(in_config(&no_key, required).contains("high SETTING-MISSING(public-key-file) 0"));
    // What the caller states counts more, and half of the settings is not enough.
    assert_eq!(
        in_config(&text("GPG", ""), setup(Signatures::Rsa, NEWEST)),
        ""
    );
    let half = at(CONFIG, &[(3, "gpg-home-dir = \"/etc/gpg\";"), (4, ""), (5, ""), (6, "")]);
    assert_eq!(
        in_config(&half, required),
        "high SETTING-MISSING(gpgme-protocol) 0"
    );
}

#[test]
fn gpg() {
    let text = |protocol: &str| {
        format!(
            "globals = {{\nno-downgrading = \"1\";\ngpg-home-dir = \"/etc/gpg\";\n\
             gpgme-protocol = \"{protocol}\";\n}};"
        )
    };
    let any = "high ANY-CERTIFICATE(gpgme-protocol) 4, ";
    for (signatures, version, protocol, expected) in [
        (Signatures::Gpg, NEWEST, "openpgp", ""),
        (Signatures::Gpg, NEWEST, "cms", ""),
        (Signatures::Gpg, (2026, 5, 2), "cms", ""),
        (Signatures::Gpg, (2026, 5, 1), "cms", any),
        (Signatures::Gpg, (2023, 12, 0), "cms", any),
        (
            Signatures::Gpg,
            (2023, 5, 0),
            "cms",
            "medium SETTING-TOO-NEW(gpg-home-dir) 3, medium SETTING-TOO-NEW(gpgme-protocol) 4, \
             high SETTING-MISSING(gpg-home-dir) 0, high SETTING-MISSING(gpgme-protocol) 0, ",
        ),
        (Signatures::Gpg, (2026, 5, 1), "openpgp", ""),
        (Signatures::Required, (2026, 5, 1), "cms", any),
        (Signatures::Gpg, NEWEST, "CMS", "medium VALUE-UNKNOWN(gpgme-protocol) 4, "),
    ] {
        let found = in_config(&text(protocol), setup(signatures, version));
        let expected = format!("{expected}{OPEN}");
        assert_eq!(found, expected, "{signatures:?} {version:?} {protocol}");
    }
    // Without a version, the worst one counts.
    assert_eq!(
        in_config(&text("cms"), Setup::new(Signatures::Gpg)),
        format!("{any}{OPEN}")
    );
}

#[test]
fn signers() {
    assert_eq!(config_at(&[(4, "")]), "low SIGNERS-NOT-LIMITED 0");
    assert_eq!(
        config_at(&[(4, "cert-purpose = \"emailProtection\";")]),
        "low SIGNERS-NOT-LIMITED 0"
    );
    assert_eq!(config_at(&[(4, "cert-purpose = \"codeSigning\";")]), "");
    // SWUpdate does not start.
    assert_eq!(
        config_at(&[(4, "cert-purpose = \"serverAuth\";")]),
        "high VALUE-UNKNOWN(cert-purpose) 4"
    );
    // High, since a crafted image without a valid signature is enough for a crash.
    // Without a version, nothing that came with 2026.12 counts as a protection.
    assert_eq!(
        in_config(CONFIG, Setup::new(Signatures::Cms)),
        format!(
            "high SIGNER-NAME-BYPASS(forced-signer-name) 4, medium NO-REVOCATION-CHECK 5, \
             info REVOCATION-LIST-NEEDED 5, {}",
            OPEN.replace(" 0", " 2")
        )
    );
    let text = at(CONFIG, &[(2, "{"), (5, ""), (6, "")]);
    assert_eq!(
        in_config(&text, setup(Signatures::Cms, (2026, 5, 1))),
        format!(
            "high SIGNER-NAME-BYPASS(forced-signer-name) 4, medium NO-REVOCATION-CHECK 0, {OPEN}"
        )
    );
    assert_eq!(
        in_config(&text, setup(Signatures::Cms, (2026, 5, 2))),
        format!("medium NO-REVOCATION-CHECK 0, {OPEN}")
    );
}

#[test]
fn revocation() {
    assert_eq!(config_at(&[(5, "")]), "medium NO-REVOCATION-CHECK 0");
    assert_eq!(config_at(&[(6, "")]), "low REVOCATION-PARTIAL 5");
    assert_eq!(config_at(&[(6, "crl-check-all = false;")]), "low REVOCATION-PARTIAL 5");
}

#[test]
fn older_images() {
    assert_eq!(config_at(&[(7, "")]), "medium OLDER-IMAGES 0");
    for zero in ["0", "0.0.0.0", "0.0.0-rc1"] {
        let text = format!("no-downgrading = \"{zero}\";");
        assert_eq!(config_at(&[(7, &text)]), "medium OLDER-IMAGES 7", "{zero}");
    }
    assert_eq!(config_at(&[(7, "no-downgrading = \"0.0.1\";")]), "");
}

#[test]
fn update_types() {
    let types = "update-types = (\n{ name = \"a\"; no-downgrading = \"1\"; },\n\
                 { name = \"b\"; },\n{ name = \"c\"; no-downgrading = \"0\"; } );";
    // b takes the limit of globals, c removes it.
    assert_eq!(
        config_after(types),
        "medium OLDER-IMAGES 13, low UPDATE-TYPE-OPTIONAL 11"
    );
    assert_eq!(
        config_at(&[(8, "update-type-required = true;"), (10, types)]),
        "medium OLDER-IMAGES 13"
    );
    let limited = "update-types = ( { name = \"a\"; no-downgrading = \"1\"; } );";
    assert_eq!(config_after(limited), "low UPDATE-TYPE-OPTIONAL 10");
    // Only a type that is required makes a limit in globals unnecessary.
    assert_eq!(
        config_at(&[(7, ""), (10, limited)]),
        "medium OLDER-IMAGES 0, low UPDATE-TYPE-OPTIONAL 10"
    );
    let required = [(7, "update-type-required = true;"), (10, limited)];
    assert_eq!(config_at(&required), "");
    // Without a version, SWUpdate may not know it.
    let found = in_config(&at(CONFIG, &required), Setup::new(Signatures::Rsa));
    assert!(found.ends_with("medium OLDER-IMAGES 0, low UPDATE-TYPE-OPTIONAL 10"));
    // SWUpdate ignores a number.
    assert_eq!(
        config_at(&[(7, "update-type-required = 1;"), (10, limited)]),
        "medium VALUE-INVALID(update-type-required) 7, medium OLDER-IMAGES 0, \
         low UPDATE-TYPE-OPTIONAL 10"
    );
    assert_eq!(
        config_at(&[(7, "update-type-required = true;"), (10, types)]),
        "medium OLDER-IMAGES 0"
    );
    assert_eq!(
        config_after("update-types = ( \"a\", { nmae = \"b\"; } );"),
        "medium NAME-UNKNOWN 10, medium NAME-UNKNOWN 10, low UPDATE-TYPE-OPTIONAL 10"
    );
}

#[test]
fn keys_for_encrypted_images() {
    assert_eq!(
        config_at(&[(8, "aes-key-file = \"/data/key\"; decryption-key-file = \"/tmp/key.pem\";")]),
        "info DECRYPTION-KEY(aes-key-file) 8, info DECRYPTION-KEY(decryption-key-file) 8, \
         low SETTING-OVERRIDDEN(aes-key-file) 8, high PATH-TEMPORARY(decryption-key-file) 8"
    );
    // Only an option has this name.
    assert_eq!(
        config_at(&[(8, "decryption-key = \"/etc/key.pem\";")]),
        "medium SETTING-NO-EFFECT(decryption-key) 8"
    );
    // Encryption does not replace a signature.
    let text = at(CONFIG, &[(3, "aes-key-file = \"/etc/key\";")]);
    assert!(in_config(&text, CMS).contains("high SETTING-MISSING(public-key-file) 0"));
}

#[test]
fn places_of_keys() {
    for (path, expected) in [
        ("/usr/share/ca.pem", ""),
        ("ca.pem", ""),
        ("/tmp/ca.pem", "high PATH-TEMPORARY(public-key-file) 3"),
        ("/data/ca.pem", "low PATH-UNUSUAL(public-key-file) 3"),
        ("/etc/../data/ca.pem", "low PATH-UNCLEAR(public-key-file) 3"),
    ] {
        let text = format!("public-key-file = \"{path}\";");
        assert_eq!(config_at(&[(3, &text)]), expected, "{path}");
    }
    assert_eq!(
        config_at(&[(5, "crl-path = \"/var/tmp/crl.pem\";")]),
        "high PATH-TEMPORARY(crl-path) 5"
    );
    for name in ["fwenv-config-location", "gen-swversions"] {
        assert_eq!(
            config_at(&[(8, &format!("{name} = \"/run/lock/fw\";"))]),
            format!("medium PATH-TEMPORARY({name}) 8")
        );
    }
}
