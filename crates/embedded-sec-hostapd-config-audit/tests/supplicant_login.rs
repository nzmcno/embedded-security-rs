//! Logins with 802.1X in `wpa_supplicant.conf`: `phase1`, `phase2`, certificates and
//! names.
//!
//! In `EAP_CLIENT`, `eap` is in line 8, `identity` in line 9, `ca_cert` in line 11,
//! `phase2` in line 13 and `anonymous_identity` in line 14.

mod common;

use common::{supplicant, with, EAP_CLIENT};

const NOTHING: [&str; 0] = [];
const CA: &str = "ca_cert=\"/etc/ssl/example-ca.pem\"";
const PHASE2: &str = "phase2=\"auth=MSCHAPV2\"";
const ANONYMOUS: &str = "anonymous_identity=\"anonymous\"";

/// The login with another method and another line in place of `phase2`.
fn login(eap: &str, phase2: &str) -> String {
    with(&with(EAP_CLIENT, "eap=PEAP", eap), PHASE2, phase2)
}

/// The login with another method and a line `phase1` in line 13. `phase2` follows it.
fn login_phase1(eap: &str, value: &str) -> String {
    login(eap, &format!("phase1={value}\n\t{PHASE2}"))
}

fn hexadecimal(text: &str) -> String {
    text.bytes().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn certificates_that_cannot_work() {
    for value in [
        "\"probe://\"",
        "\"hash://server/sha256/0f\"",
        "70726f62653a2f2f",
        "P\"probe:\\x2f/\"",
    ] {
        let text = with(EAP_CLIENT, CA, &format!("ca_cert={value}"));
        assert_eq!(supplicant(text), ["CA-UNUSABLE(ca_cert) 11:1"], "{value}");
    }
    // The hash of one server needs no name, in any form of the text.
    let hash = format!("hash://server/sha256/{}", "0f".repeat(32));
    let name = "\tdomain_match=\"radius.example.org\"\n";
    let text = with(EAP_CLIENT, name, "");
    for value in [format!("\"{hash}\""), hexadecimal(&hash)] {
        let text = with(&text, CA, &format!("ca_cert={value}"));
        assert_eq!(supplicant(text), NOTHING, "{value}");
    }
}

#[test]
fn words_of_phase1() {
    for (eap, words, expected) in [
        (
            "eap=PEAP",
            "tls_disable_tlsv1_0=1 tls_disable_tlsv1_0=0",
            &["TLS-OLD(phase1) 13:1"][..],
        ),
        ("eap=TLS", "tls_disable_tlsv1_2=1", &["TLS-OLD(phase1) 13:1"]),
        ("eap=PEAP", "tls_disable_time_checks=1", &["TLS-CHECK-WEAK(phase1) 13:1"]),
        ("eap=PEAP", "allow_canned_success=1", &["CANNED-SUCCESS 13:1"]),
        ("eap=PEAP", "peapver=0 phase2_auth=0", &["INNER-AUTH-OFF 13:1"]),
        ("eap=PEAP", "peapver=0 phase2_auth=1", &[]),
        ("eap=PEAP", "crypto_binding=0", &["SETTING-NOT-JUDGED 13:1"]),
        // The word has no effect with this method.
        ("eap=TTLS", "phase2_auth=0", &[]),
        ("eap=PEAP", "fast_provisioning=1", &[]),
        ("eap=FAST", "fast_provisioning=1", &["PAC-UNAUTHENTICATED 13:1"]),
        ("eap=FAST", "fast_provisioning=2", &[]),
        ("eap=FAST", "fast_provisioning=3", &["PAC-UNAUTHENTICATED 13:1"]),
        (
            "eap=TEAP",
            "teap_provisioning=1",
            &["PAC-UNAUTHENTICATED 13:1", "INNER-PLAINTEXT 14:1"],
        ),
        // No method with TLS.
        (
            "eap=PWD",
            "tls_disable_tlsv1_0=0 allow_canned_success=1",
            &["CANNED-SUCCESS 13:1"],
        ),
    ] {
        for value in [
            format!("\"{words}\""),
            hexadecimal(words),
            format!("P\"{}\"", words.replace('=', "\\x3d")),
        ] {
            let text = login_phase1(eap, &value);
            assert_eq!(supplicant(text), expected, "{eap} {value}");
        }
    }
    // What cannot be read is reported and not judged.
    let text = login_phase1("eap=PEAP", "allow_canned_success=1");
    assert_eq!(supplicant(text), ["VALUE-MALFORMED(phase1) 13:1"]);
}

#[test]
fn inner_methods() {
    for (eap, phase2, expected) in [
        ("eap=PEAP", "phase2=\"auth=GTC\"", &["INNER-PLAINTEXT 13:1"][..]),
        ("eap=PEAP", "phase2=617574683d475443", &["INNER-PLAINTEXT 13:1"]),
        ("eap=TTLS", "phase2=\"auth=PAP\"", &["INNER-PLAINTEXT 13:1"]),
        ("eap=TTLS", PHASE2, &[]),
        ("eap=FAST", PHASE2, &[]),
        // The server chooses.
        ("eap=PEAP", "#", &["INNER-PLAINTEXT 8:1"]),
        ("eap=PEAP", "phase2=\"autheap=MSCHAPV2\"", &["INNER-PLAINTEXT 13:1"]),
        // TEAP has a request for the password outside of EAP.
        ("eap=TEAP", PHASE2, &["INNER-PLAINTEXT 13:1"]),
        // A method that does not start with this text.
        ("eap=PEAP", "phase2=\"auth=PAP\"", &["VALUE-MALFORMED(phase2) 13:1"]),
        ("eap=TTLS", "phase2=\"auth=GTC\"", &["VALUE-MALFORMED(phase2) 13:1"]),
        ("eap=PEAP", "phase2=\"auth=mschapv2\"", &["VALUE-MALFORMED(phase2) 13:1"]),
        ("eap=PEAP TTLS", "phase2=\"auth=PAP\"", &["INNER-PLAINTEXT 13:1"]),
        ("eap=PEAP", "phase2=auth=GTC", &["VALUE-MALFORMED(phase2) 13:1"]),
        (
            "eap=PEAP",
            "phase2=\"auth=MSCHAPV2 made_up=1\"",
            &["SETTING-NOT-JUDGED 13:1"],
        ),
        // No tunnel.
        ("eap=TLS", "phase2=\"auth=GTC\"", &[]),
        ("eap=PWD", "phase2=\"auth=GTC\"", &[]),
    ] {
        assert_eq!(supplicant(login(eap, phase2)), expected, "{eap} {phase2}");
    }
    // Without `eap`, a method that one of the tunnels allows is enough.
    let text = with(&login("eap=PEAP", "phase2=\"auth=GTC\""), "\teap=PEAP\n", "");
    assert_eq!(supplicant(text), ["INNER-PLAINTEXT 12:1"]);
}

#[test]
fn password_for_an_unverified_server() {
    for (eap, phase2, line) in [
        ("eap=TTLS", "phase2=\"auth=PAP\"", 13),
        ("eap=PEAP", "phase2=\"auth=GTC\"", 13),
        ("eap=PEAP", "#", 8),
    ] {
        let text = with(&login(eap, phase2), CA, "#");
        let password = format!("INNER-PLAINTEXT-UNVERIFIED {line}:1");
        let expected = ["CA-MISSING 8:1", password.as_str()];
        assert_eq!(supplicant(text), expected, "{eap} {phase2}");
    }
    // The login fails before the password is sent.
    let text = with(&login("eap=TTLS", "phase2=\"auth=PAP\""), CA, "ca_cert=\"probe://\"");
    assert_eq!(supplicant(text), ["CA-UNUSABLE(ca_cert) 11:1", "INNER-PLAINTEXT 13:1"]);
}

#[test]
fn inner_certificates() {
    let ca2 = "ca_cert2=\"/etc/ssl/example-inner.pem\"";
    for (eap, lines, expected) in [
        (
            "eap=PEAP",
            String::from("phase2=\"auth=TLS\""),
            &["INNER-CA-MISSING 13:1"][..],
        ),
        ("eap=TTLS", "phase2=\"autheap=TLS\"".into(), &["INNER-CA-MISSING 13:1"]),
        ("eap=PEAP", format!("phase2=\"auth=TLS\"\n\t{ca2}"), &[]),
        ("eap=PEAP", format!("{ca2}\n\tphase2=\"auth=TLS\""), &[]),
        (
            "eap=PEAP",
            "phase2=\"auth=TLS\"\n\tca_path2=\"/etc/ssl/certs\"".into(),
            &[],
        ),
        (
            "eap=PEAP",
            "phase2=\"auth=TLS\"\n\tca_cert2=\"probe://\"".into(),
            &["CA-UNUSABLE(ca_cert2) 14:1"],
        ),
        // A key makes TLS possible if no method is chosen.
        (
            "eap=PEAP",
            "private_key2=\"/etc/ssl/example.key\"".into(),
            &["INNER-PLAINTEXT 8:1", "INNER-CA-MISSING 8:1"],
        ),
        // The words about TLS concern an inner method with TLS only.
        (
            "eap=PEAP",
            format!("phase2=\"auth=TLS tls_disable_tlsv1_1=0 tls_allow_md5=1\"\n\t{ca2}"),
            &["TLS-OLD(phase2) 13:1", "TLS-CHECK-WEAK(phase2) 13:1"],
        ),
        (
            "eap=PEAP",
            "phase2=\"auth=MSCHAPV2 tls_disable_tlsv1_1=0\"".into(),
            &[],
        ),
        ("eap=PEAP", format!("{PHASE2}\n\tca_cert2=\"probe://\""), &[]),
    ] {
        assert_eq!(supplicant(login(eap, &lines)), expected, "{eap} {lines}");
    }
}

#[test]
fn login_names() {
    for (eap, anonymous, expected) in [
        ("eap=PEAP", "#", &["IDENTITY-CLEAR 9:1"][..]),
        ("eap=PEAP", "anonymous_identity=NULL", &["IDENTITY-CLEAR 9:1"]),
        // An empty name is sent as it is.
        ("eap=PEAP", "anonymous_identity=\"\"", &[]),
        (
            "eap=PEAP",
            "anonymous_identity=anonymous",
            &["VALUE-MALFORMED(anonymous_identity) 14:1"],
        ),
        ("eap=TLS", "#", &[]),
        ("eap=PWD", "#", &[]),
    ] {
        let text = with(&login(eap, PHASE2), ANONYMOUS, anonymous);
        assert_eq!(supplicant(text), expected, "{eap} {anonymous}");
    }
    let without = with(EAP_CLIENT, ANONYMOUS, "#");
    assert_eq!(supplicant(with(&without, "identity=\"user\"", "#")), NOTHING);
    let text = with(&without, "identity=\"user\"", "identity=user");
    assert_eq!(supplicant(text), ["VALUE-MALFORMED(identity) 9:1"]);
}

/// The usual short form of a login, with a verified server.
#[test]
fn a_short_login_gives_hints_only() {
    let text = with(EAP_CLIENT, &format!("\t{PHASE2}\n\t{ANONYMOUS}\n"), "");
    assert_eq!(supplicant(text), ["INNER-PLAINTEXT 8:1", "IDENTITY-CLEAR 9:1"]);
}
