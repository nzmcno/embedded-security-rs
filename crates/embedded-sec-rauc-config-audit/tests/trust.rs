//! Signers, revocation, versions, formats and secrets.

mod common;

use common::{at, found_after, found_at, found_for, version};
use embedded_sec_rauc_config_audit::{audit_config, FindingKind, Findings};

#[test]
fn keyring() {
    assert_eq!(found_at(&[(9, "")]), "high KEYRING-MISSING 0");
    assert_eq!(
        found_at(&[(9, "directory=/etc/rauc/certs")]),
        "info KEYRING-DIRECTORY 9"
    );
}

#[test]
fn purposes() {
    for (value, expected) in [
        ("codesign", ""),
        ("codesign-rauc", ""),
        ("smimesign", "low SIGNERS-NOT-LIMITED 11"),
        // The weakest of all.
        ("any", "medium PURPOSE-UNSUITABLE 11"),
        ("sslclient", "medium PURPOSE-UNSUITABLE 11"),
        ("timestampsign", "medium PURPOSE-UNSUITABLE 11"),
        ("codeSign", "high PURPOSE-UNKNOWN 11"),
    ] {
        let line = format!("check-purpose={value}");
        assert_eq!(found_at(&[(11, line.as_str())]), expected, "{value}");
    }
    assert_eq!(found_at(&[(11, "")]), "low SIGNERS-NOT-LIMITED 0");
    let text = at(&[(11, "check-purpose=codesign-rauc")]);
    assert!(found_for(&text, version(11, 0)).contains("high PURPOSE-UNKNOWN 11"));
}

#[test]
fn signer_names() {
    for (list, expected) in [
        ("Release Key", ""),
        ("Release Key;Backup Key;", ""),
        ("", "high SIGNER-LIST-EMPTY 11"),
        ("Release;Backup*", "medium SIGNER-ENTRY 11"),
        ("Release;;Backup", "medium SIGNER-ENTRY 11"),
        (r"Release\x", "high VALUE-INVALID 11"),
    ] {
        let line = format!("allowed-signer-cns={list}");
        assert_eq!(found_at(&[(11, line.as_str())]), expected, "{list}");
    }

    let text = at(&[(11, "allowed-signer-cns=Release ; Backup")]);
    let findings: Findings<8> = audit_config(text.as_bytes(), None);
    let entries = findings
        .iter()
        .find(|finding| finding.kind == FindingKind::SignerEntryUnusual);
    assert_eq!(entries.map(|finding| finding.count), Some(2));
}

#[test]
fn certificates() {
    assert_eq!(found_at(&[(10, "")]), "medium NO-REVOCATION-CHECK 0");
    assert_eq!(
        found_at(&[(10, "check-crl=false")]),
        "medium NO-REVOCATION-CHECK 10"
    );
    assert_eq!(
        found_at(&[(12, "use-bundle-signing-time=true")]),
        "medium SIGNING-TIME 12"
    );
    assert_eq!(found_at(&[(12, "use-bundle-signing-time=0")]), "");
    assert_eq!(
        found_at(&[(12, "allow-partial-chain=1")]),
        "low PARTIAL-CHAIN 12"
    );
}

#[test]
fn older_bundles() {
    assert_eq!(found_at(&[(6, "")]), "medium OLDER-BUNDLES 0");
    assert_eq!(
        found_at(&[(6, "min-bundle-version=0.0+5")]),
        "medium OLDER-BUNDLES 6"
    );
    assert_eq!(found_at(&[(6, "min-bundle-version=0.0.1-rc1")]), "");
}

#[test]
fn formats() {
    let default = at(&[(4, "")]);
    assert_eq!(found_at(&[(4, "")]), "medium PLAIN-ALLOWED 0");
    for old in [None, version(15, 1), version(4, 0)] {
        assert!(found_for(&default, old).contains("high PLAIN-ALLOWED 0"));
    }
    assert_eq!(
        found_at(&[(4, "bundle-formats=+verity")]),
        "medium PLAIN-ALLOWED 4"
    );
    assert_eq!(found_at(&[(4, "bundle-formats=-plain")]), "");
    assert_eq!(
        found_at(&[(4, "bundle-formats=crypt")]),
        "high DECRYPTION-KEY-MISSING 4"
    );

    // Plain bundles cannot be streamed, and nothing could before 1.7.
    let plain = at(&[(4, "bundle-formats=plain")]);
    assert!(!found_for(&plain, version(15, 2)).contains("STREAMING"));
    assert!(!found_for(&default, version(6, 0)).contains("STREAMING"));
}

#[test]
fn keys_and_secrets() {
    let crypt = (4, "bundle-formats=crypt");
    assert_eq!(
        found_at(&[crypt, (22, "[encryption]\nkey=/etc/rauc/key.pem")]),
        "info DECRYPTION-KEY 23"
    );
    assert_eq!(
        found_after("[encryption]\nkey=pkcs11:token=t;object=k?pin-value=0000"),
        "medium PIN-IN-TEXT 23, info DECRYPTION-KEY 23"
    );
    assert_eq!(
        found_at(&[(7, "# key=pkcs11:object=k?pin-value=0000")]),
        "medium PIN-IN-TEXT 7"
    );
    assert_eq!(
        found_at(&[(7, "# https://user:invented@updates.example/")]),
        "medium PASSWORD-IN-URL 7"
    );
}
