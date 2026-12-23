//! Audits the keys of a made-up station with OCPP 1.6.
//!
//! A real program takes them from the answer to `GetConfiguration`, or from the storage of
//! the station itself.

use embedded_sec_ocpp_config_audit::{audit_keys, Findings, Key, Setup, Severity};

fn main() {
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
    // The password is the identity, filled up with zeros. A real one must be random.
    let setup = Setup::new()
        .with_identity("CP-1042")
        .with_authorization_key("43502d31303432303030303030303030")
        .with_central_system("ws://csms.example.test/ocpp")
        .with_signed_firmware(true);
    let findings: Findings<32> = audit_keys(&keys, &setup);
    for finding in findings.iter() {
        println!("{finding}");
    }
    if findings.dropped() > 0 {
        println!("{} more findings", findings.dropped());
    }
    let verdict = match findings.highest_severity() {
        Some(Severity::High | Severity::Medium) => "review before use",
        Some(_) => "check that this is intended",
        None => "nothing found",
    };
    println!("{verdict}");
}
