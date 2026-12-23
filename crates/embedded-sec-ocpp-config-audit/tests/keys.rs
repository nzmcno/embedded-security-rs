//! Rules for the keys of OCPP 1.6, and those that all versions share.

mod common;

use common::{in_keys, keys_with, setup, DIGITS, PASSWORD, PLAIN, TLS};
use embedded_sec_ocpp_config_audit::{audit_keys, FindingKind, Findings, Key, Place, Setup};

/// Findings of the quiet keys with these changes.
fn with(changes: &[(&str, &str)]) -> String {
    in_keys(&keys_with(changes), &setup())
}

/// Findings of the quiet keys with this security profile and address.
fn connected(profile: &str, address: &str) -> String {
    in_keys(
        &keys_with(&[("SecurityProfile", profile)]),
        &setup().with_central_system(address),
    )
}

#[test]
fn nothing_to_report() {
    assert_eq!(with(&[]), "");
    // Known customers who charge while offline are the usual choice.
    assert_eq!(with(&[("AuthorizationCacheEnabled", "true")]), "");
    assert_eq!(with(&[("StopTransactionOnInvalidId", "false")]), "");
    assert_eq!(with(&[("HeartbeatInterval", "86400")]), "");
}

#[test]
fn security_profile_and_address() {
    for (profile, address, expected) in [
        ("0", PLAIN, "high PROFILE-0 k0"),
        ("1", PLAIN, "high PROFILE-1 k0"),
        ("2", PLAIN, "high ADDRESS-PLAIN S"),
        ("4", PLAIN, "high PROFILE-UNCLEAR k0"),
        ("", PLAIN, "high PROFILE-UNCLEAR k0"),
        ("0", TLS, "medium PROFILE-0 k0, medium ADDRESS-TLS S"),
        ("1", TLS, "medium PROFILE-1 k0, medium ADDRESS-TLS S"),
        ("2", TLS, ""),
        ("4", TLS, "high PROFILE-UNCLEAR k0"),
        ("2", "csms.example.test", "medium ADDRESS-UNCLEAR S"),
        ("2", "https://csms.example.test", "medium ADDRESS-UNCLEAR S"),
        ("2", "wss://a:b@csms.example.test", "medium ADDRESS-LOGIN S"),
        (
            "3",
            TLS,
            "low ORGANIZATION K, info UNSTATED(station certificate) S",
        ),
    ] {
        assert_eq!(connected(profile, address), expected, "{profile} {address}");
    }
}

#[test]
fn a_private_network_helps_a_password_only() {
    let private = setup().with_central_system(PLAIN).with_private_network();
    for (profile, expected) in [
        ("0", "high PROFILE-0 k0"),
        ("1", "medium PROFILE-1 k0"),
        ("2", "high ADDRESS-PLAIN S"),
    ] {
        let keys = keys_with(&[("SecurityProfile", profile)]);
        assert_eq!(in_keys(&keys, &private), expected);
    }
}

#[test]
fn a_missing_profile_is_not_better_than_none() {
    let plain = setup().with_central_system(PLAIN);
    let keys = keys_with(&[]);
    // Not supplied.
    assert_eq!(in_keys(&keys[1..], &plain), "high PROFILE-MISSING K");
    assert_eq!(in_keys(&keys[1..], &setup()), "medium PROFILE-MISSING K");
    // Not known to the station.
    let mut unknown = keys.clone();
    unknown[0] = Key::unknown("SecurityProfile");
    assert_eq!(in_keys(&unknown, &plain), "high PROFILE-MISSING K");
    // Known, but without a value.
    let mut empty = keys;
    empty[0] = Key::new("SecurityProfile", None, false);
    assert_eq!(in_keys(&empty, &setup()), "high PROFILE-UNCLEAR k0");
}

#[test]
fn settings_of_the_security_extension() {
    for (name, value, expected) in [
        ("AllowSecurityProfileDowngrade", "true", "low DOWNGRADE k7"),
        ("AllowSecurityProfileDowngrade", "false", ""),
        ("AllowCentralSystemTLSWildcards", "true", "medium WILDCARD k7"),
        ("AdditionalRootCertificateCheck", "false", "info ROOT-CHECK k7"),
        ("AdditionalRootCertificateCheck", "true", ""),
        ("CertificateStoreMaxLength", "5", ""),
    ] {
        assert_eq!(with(&[(name, value)]), expected, "{name}={value}");
    }
    // Without TLS, wildcards and root certificates matter less.
    assert_eq!(
        in_keys(
            &keys_with(&[
                ("SecurityProfile", "1"),
                ("AllowCentralSystemTLSWildcards", "true"),
                ("AdditionalRootCertificateCheck", "false"),
            ]),
            &setup().with_central_system(PLAIN)
        ),
        "info WILDCARD k7, high PROFILE-1 k0"
    );
}

#[test]
fn certificate_of_the_station() {
    let keys = keys_with(&[("SecurityProfile", "3"), ("CpoName", "Example Charging")]);
    for (setup, expected) in [
        (setup(), "info UNSTATED(station certificate) S"),
        (setup().with_station_certificate(false), "medium NO-CERTIFICATE S"),
        (setup().with_station_certificate(true), ""),
        // No password is needed.
        (setup().with_station_certificate(true).without_password(), ""),
    ] {
        assert_eq!(in_keys(&keys, &setup), expected);
    }
}

#[test]
fn charging() {
    let cases: &[(&[(&str, &str)], &str)] = &[
        (
            &[("AllowOfflineTxForUnknownId", "true")],
            "medium UNKNOWN-OFFLINE k7",
        ),
        (&[("AllowOfflineTxForUnknownId", "False")], ""),
        (
            &[("AllowOfflineTxForUnknownId", "maybe")],
            "medium VALUE(AllowOfflineTxForUnknownId) k7, medium UNKNOWN-OFFLINE k7",
        ),
        (
            &[("AuthorizeRemoteTxRequests", "false")],
            "info REMOTE-START k3",
        ),
        (
            &[("LocalPreAuthorize", "")],
            "medium VALUE(LocalPreAuthorize) k2",
        ),
        (
            &[("StopTransactionOnEVSideDisconnect", "false")],
            "medium UNPLUGGED k7",
        ),
        (
            &[("ContractValidationOffline", "true")],
            "info CONTRACT-OFFLINE k7",
        ),
        (
            &[
                ("ContractValidationOffline", "true"),
                ("ISO15118PnCEnabled", "true"),
            ],
            "low CONTRACT-OFFLINE k7",
        ),
        (
            &[
                ("ContractValidationOffline", "true"),
                ("ISO15118PnCEnabled", "false"),
            ],
            "",
        ),
        (
            &[("TransactionMessageAttempts", "0")],
            "low NO-REPEATS k5",
        ),
        (&[("WebSocketPingInterval", "0")], "info PING-OFF k7"),
        (
            &[("WebSocketPingInterval", "-1")],
            "medium VALUE(WebSocketPingInterval) k7",
        ),
    ];
    for (changes, expected) in cases {
        assert_eq!(with(changes), *expected, "{changes:?}");
    }
}

#[test]
fn energy_for_refused_cards() {
    for (stop, energy, expected) in [
        ("true", "50000", "info INVALID-ENERGY k7"),
        ("false", "0", ""),
        ("false", "10000", "low INVALID-ENERGY k7"),
        ("false", "10001", "medium INVALID-ENERGY k7"),
        (
            "false",
            "-5",
            "medium VALUE(MaxEnergyOnInvalidId) k7, medium INVALID-ENERGY k7",
        ),
        (
            "off",
            "10001",
            "medium VALUE(StopTransactionOnInvalidId) k4, medium INVALID-ENERGY k7",
        ),
    ] {
        assert_eq!(
            with(&[
                ("StopTransactionOnInvalidId", stop),
                ("MaxEnergyOnInvalidId", energy),
            ]),
            expected,
            "{stop} {energy}"
        );
    }
}

#[test]
fn free_charging_is_a_choice() {
    let keys = keys_with(&[
        ("AllowOfflineTxForUnknownId", "true"),
        ("StopTransactionOnEVSideDisconnect", "false"),
    ]);
    assert_eq!(
        in_keys(&keys, &setup().with_free_charging()),
        "info UNKNOWN-OFFLINE k7, info UNPLUGGED k8"
    );
}

#[test]
fn file_transfer() {
    for (value, expected) in [
        ("FTP", "medium PLAIN-TRANSFER k6"),
        ("http", "medium PLAIN-TRANSFER k6"),
        ("FTP, FTPS", "low PLAIN-TRANSFER k6"),
        ("FTPS,HTTPS", ""),
        ("", ""),
        (
            "SCP",
            "medium VALUE(SupportedFileTransferProtocols) k6, medium PLAIN-TRANSFER k6",
        ),
    ] {
        assert_eq!(
            with(&[("SupportedFileTransferProtocols", value)]),
            expected,
            "{value:?}"
        );
    }
}

#[test]
fn passwords() {
    // "CP-1042000000000"
    let padded = "43502d31303432303030303030303030";
    for (digits, expected) in [
        (DIGITS, ""),
        ("", "high PASSWORD-MISSING K"),
        (&DIGITS[..30], "high PASSWORD-SHORT K"),
        (PASSWORD, "medium PASSWORD-FORMAT K"),
        (
            "0000000000000000000000000000000000000000",
            "high PASSWORD-SIMPLE K",
        ),
        (padded, "high PASSWORD-IDENTITY K"),
        ("CP-1042", "high PASSWORD-SHORT K, medium PASSWORD-FORMAT K, high PASSWORD-IDENTITY K"),
    ] {
        let setup = setup()
            .with_authorization_key(digits)
            .with_identity("CP-1042");
        assert_eq!(in_keys(&keys_with(&[]), &setup), expected);
    }
    assert_eq!(
        in_keys(&keys_with(&[]), &setup().without_password()),
        "high PASSWORD-MISSING K"
    );
}

#[test]
fn a_secret_that_the_station_gives_out() {
    for (value, expected) in [
        (Some(DIGITS), "high SECRET-READABLE(AuthorizationKey) k7"),
        (Some("0011"), "medium SECRET-READABLE(AuthorizationKey) k7"),
        (Some("********"), ""),
        (Some(""), ""),
        (None, ""),
    ] {
        let mut keys = keys_with(&[]);
        keys.push(Key::new("AuthorizationKey", value, false));
        assert_eq!(in_keys(&keys, &setup()), expected);
    }
    let mut keys = keys_with(&[]);
    keys.push(Key::new("AuthorizationKey", None, true));
    assert_eq!(in_keys(&keys, &setup()), "low PASSWORD-FIXED k7");
}

#[test]
fn what_nobody_stated() {
    assert_eq!(
        in_keys(&keys_with(&[]), &Setup::new()),
        "info ADDRESS-MISSING S, info UNSTATED(password) K, info UNSTATED(signed firmware) S, \
         info UNSTATED(security events) S"
    );
    let setup = setup()
        .with_signed_firmware(false)
        .with_security_events(false);
    assert_eq!(
        in_keys(&keys_with(&[]), &setup),
        "high FIRMWARE-UNSIGNED S, low NO-EVENTS S"
    );
}

#[test]
fn missing_keys() {
    let keys = [Key::new("SecurityProfile", Some("2"), false)];
    assert_eq!(
        in_keys(&keys, &setup()),
        "low MISSING(LocalAuthorizeOffline) K, low MISSING(LocalPreAuthorize) K, \
         low MISSING(AuthorizeRemoteTxRequests) K, low MISSING(StopTransactionOnInvalidId) K, \
         low MISSING(TransactionMessageAttempts) K, \
         info MISSING(SupportedFileTransferProtocols) K"
    );
    assert_eq!(in_keys(&[], &setup()), "high NO-SETTINGS K");
}

#[test]
fn names() {
    for (name, value, expected) in [
        ("SecurityProfle", "3", "medium NAME-SIMILAR(SecurityProfile) k7"),
        (
            "Authorization_Key",
            "0011",
            "medium NAME-SIMILAR(AuthorizationKey) k7, medium VENDOR-SECRET k7",
        ),
        ("", "1", "medium NAME-INVALID k7"),
        ("AcmeText", "Hello", "info VENDOR k7"),
        ("AcmeMode", "true", "info VENDOR k7, info VENDOR-ON k7"),
        (
            "AcmeWifiPassword",
            "hunter22",
            "medium VENDOR-SECRET k7, info VENDOR k7",
        ),
        ("AcmePasswordLength", "16", "info VENDOR k7"),
        ("AcmeWifiPassword", "****", "info VENDOR k7"),
    ] {
        assert_eq!(with(&[(name, value)]), expected, "{name:?}");
    }
    assert_eq!(
        with(&[("AcmeA", "1"), ("AcmeB", "on"), ("AcmeC", "2")]),
        "info VENDOR k7 x3, info VENDOR-ON k8"
    );
    // The caller asked for a key with a typing error.
    let mut keys = keys_with(&[]);
    keys.push(Key::unknown("LocalPreAuthorise"));
    keys.push(Key::unknown("AcmeMode"));
    assert_eq!(
        in_keys(&keys, &setup()),
        "medium NAME-SIMILAR(LocalPreAuthorize) k7"
    );
}

#[test]
fn a_repeated_key_is_judged_twice() {
    let mut keys = keys_with(&[]);
    keys.push(Key::new("securityprofile", Some("1"), false));
    assert_eq!(
        in_keys(&keys, &setup().with_central_system(PLAIN)),
        "medium REPEATED(SecurityProfile) k7 < k0, high PROFILE-1 k7"
    );
}

#[test]
fn limits() {
    let long = "1".repeat(2501);
    assert_eq!(
        with(&[("WebSocketPingInterval", &long)]),
        "high VALUE-TOO-LONG(WebSocketPingInterval) k7"
    );

    let mut keys = keys_with(&[]);
    keys.resize(4096, Key::new("HeartbeatInterval", Some("60"), false));
    assert_eq!(in_keys(&keys, &setup()), "");
    keys.push(Key::new("AllowOfflineTxForUnknownId", Some("true"), false));
    let findings: Findings<4> = audit_keys(&keys, &setup());
    assert!(findings.contains(FindingKind::TooManySettings));
    assert!(!findings.contains(FindingKind::UnknownOffline));
    assert_eq!(
        findings.iter().next().map(|finding| finding.place),
        Some(Place::Key(4096))
    );
}
