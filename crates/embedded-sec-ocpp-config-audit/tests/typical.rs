//! The usual stations and the example of the README.

mod common;

use common::{in_keys, in_variables, setup, variables_with, DIGITS, PASSWORD, PLAIN, TLS};
use embedded_sec_ocpp_config_audit::{audit_keys, ConnectionProfile, Findings, Key, Setup};

/// A usual answer to `GetConfiguration`.
fn usual_keys(profile: &str) -> [Key<'_>; 13] {
    [
        Key::new("SecurityProfile", Some(profile), false),
        Key::new("AuthorizationKey", None, false),
        Key::new("AuthorizeRemoteTxRequests", Some("true"), false),
        Key::new("LocalAuthorizeOffline", Some("true"), false),
        Key::new("LocalPreAuthorize", Some("false"), false),
        Key::new("AllowOfflineTxForUnknownId", Some("false"), false),
        Key::new("StopTransactionOnInvalidId", Some("true"), false),
        Key::new("StopTransactionOnEVSideDisconnect", Some("true"), false),
        Key::new("AuthorizationCacheEnabled", Some("true"), false),
        Key::new("HeartbeatInterval", Some("300"), false),
        Key::new("WebSocketPingInterval", Some("60"), false),
        Key::new("TransactionMessageAttempts", Some("3"), false),
        Key::new(
            "SupportedFileTransferProtocols",
            Some("FTP,HTTP,HTTPS"),
            true,
        ),
    ]
}

#[test]
fn usual_stations_with_ocpp_1_6() {
    for (profile, address, expected) in [
        ("1", PLAIN, "low PLAIN-TRANSFER k12, high PROFILE-1 k0"),
        ("2", TLS, "low PLAIN-TRANSFER k12"),
    ] {
        let setup = setup().with_central_system(address);
        assert_eq!(in_keys(&usual_keys(profile), &setup), expected);
    }
    // The same station with profile 1 behind an encrypted VPN of the operator.
    let private = setup().with_central_system(PLAIN).with_private_network();
    assert_eq!(
        in_keys(&usual_keys("1"), &private),
        "low PLAIN-TRANSFER k12, medium PROFILE-1 k0"
    );
}

#[test]
fn usual_stations_with_ocpp_2() {
    for (profile, address, number, expected) in [
        (
            "1",
            PLAIN,
            1,
            "low PLAIN-TRANSFER v7, low CACHE-LIFETIME v11, high PROFILE-1 p0",
        ),
        (
            "2",
            TLS,
            2,
            "low PLAIN-TRANSFER v7, low CLOCK v10, low CACHE-LIFETIME v11",
        ),
    ] {
        let variables = variables_with(&[
            ("SecurityCtrlr", "SecurityProfile", profile),
            ("OCPPCommCtrlr", "FileTransferProtocols", "FTP,HTTP,HTTPS"),
            ("ClockCtrlr", "TimeSource", "Heartbeat"),
            ("AuthCacheCtrlr", "Enabled", "true"),
        ]);
        let profiles = [ConnectionProfile::new(1, address, number)];
        assert_eq!(in_variables(&variables, &profiles, &setup()), expected);
    }
}

#[test]
fn a_careful_station_with_profile_3() {
    let mut keys = usual_keys("3").to_vec();
    keys[12] = Key::new("SupportedFileTransferProtocols", Some("HTTPS"), true);
    keys.push(Key::new("CpoName", Some("Example Charging"), false));
    let setup = setup().with_station_certificate(true).without_password();
    assert_eq!(in_keys(&keys, &setup), "");
}

#[test]
fn good_passwords_of_the_other_tests() {
    // 20 bytes and 16 characters.
    assert_eq!((DIGITS.len(), PASSWORD.len()), (40, 16));
}

/// The same input as in `examples/audit_station.rs`.
#[test]
fn example_of_the_readme() {
    let keys = [
        Key::new("SecurityProfile", Some("2"), false),
        Key::new("AuthorizationKey", None, false),
        Key::new("AllowOfflineTxForUnknownId", Some("true"), false),
        Key::new("LocalAuthorizeOffline", Some("true"), false),
        Key::new("LocalPreAuthorize", Some("false"), false),
        Key::new("AuthorizeRemoteTxRequests", Some("true"), false),
        Key::new("StopTransactionOnInvalidId", Some("true"), false),
        Key::new("TransactionMessageAttempts", Some("3"), false),
        Key::new("SupportedFileTransferProtocols", Some("FTP,HTTPS"), true),
        Key::new("AcmeDisplayText", Some("Welcome"), false),
    ];
    let setup = Setup::new()
        .with_identity("CP-1042")
        .with_authorization_key("43502d31303432303030303030303030")
        .with_central_system("ws://csms.example.test/ocpp")
        .with_signed_firmware(true);
    let findings: Findings<32> = audit_keys(&keys, &setup);
    let lines: Vec<String> = findings.iter().map(ToString::to_string).collect();
    assert_eq!(
        lines,
        [
            "[info] OCPP-VENDOR: key 9: settings outside of the standard, not judged",
            "[medium] OCPP-UNKNOWN-OFFLINE: key 2: every unknown card can charge while the \
             station is offline",
            "[low] OCPP-PLAIN-TRANSFER: key 8: FTP or HTTP is possible for firmware and logs; \
             use addresses with HTTPS",
            "[high] OCPP-ADDRESS-PLAIN: setup: the address has no TLS, but the security profile \
             needs it",
            "[high] OCPP-PASSWORD-IDENTITY: key 1: the password is the identity of the station \
             or little more",
            "[info] OCPP-UNSTATED: setup: security events: no setting shows this and the caller \
             did not state it; not judged",
        ]
    );
}
