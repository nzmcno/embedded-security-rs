//! Settings with nothing to report, and a short form of findings.

// Every test file uses only a part of this module.
#![allow(dead_code)]

use embedded_sec_ocpp_config_audit::{
    audit_keys, audit_variables, ConnectionProfile, FindingKind, Findings, Key, Place, Setup,
    Variable,
};

/// 20 bytes in hexadecimal digits.
pub const DIGITS: &str = "7c1e94b2d05f3a886b17e4c920fd5a3176ce08b4";
pub const PASSWORD: &str = "kX7mQ2vT9pLw4RzB";
pub const PLAIN: &str = "ws://csms.example.test/ocpp";
pub const TLS: &str = "wss://csms.example.test/ocpp";

pub const QUIET_KEYS: [(&str, &str); 7] = [
    ("SecurityProfile", "2"),
    ("LocalAuthorizeOffline", "true"),
    ("LocalPreAuthorize", "false"),
    ("AuthorizeRemoteTxRequests", "true"),
    ("StopTransactionOnInvalidId", "true"),
    ("TransactionMessageAttempts", "3"),
    ("SupportedFileTransferProtocols", "HTTPS"),
];

pub const QUIET_VARIABLES: [(&str, &str, &str); 11] = [
    ("SecurityCtrlr", "SecurityProfile", "2"),
    ("SecurityCtrlr", "CertificateEntries", "2"),
    ("AuthCtrlr", "LocalAuthorizeOffline", "true"),
    ("AuthCtrlr", "LocalPreAuthorize", "false"),
    ("AuthCtrlr", "AuthorizeRemoteStart", "true"),
    ("TxCtrlr", "StopTxOnInvalidId", "true"),
    ("TxCtrlr", "StopTxOnEVSideDisconnect", "true"),
    ("OCPPCommCtrlr", "FileTransferProtocols", "HTTPS"),
    ("OCPPCommCtrlr", "MessageAttempts", "3"),
    ("OCPPCommCtrlr", "NetworkConfigurationPriority", "1"),
    ("ClockCtrlr", "TimeSource", "NTP,Heartbeat"),
];

pub const QUIET_PROFILE: ConnectionProfile<'static> = ConnectionProfile::new(1, TLS, 2);

/// Good passwords, TLS, signed firmware, security events.
pub fn setup() -> Setup<'static> {
    Setup::new()
        .with_authorization_key(DIGITS)
        .with_basic_auth_password(PASSWORD)
        .with_central_system(TLS)
        .with_signed_firmware(true)
        .with_security_events(true)
}

/// The quiet keys. A change replaces the key of this name or is added at the end, from
/// index 7 on.
pub fn keys_with<'a>(changes: &[(&'a str, &'a str)]) -> Vec<Key<'a>> {
    let mut entries: Vec<(&'a str, &'a str)> = QUIET_KEYS.to_vec();
    for &(name, value) in changes {
        let found = entries.iter().position(|entry| entry.0 == name);
        match found {
            Some(index) => entries[index].1 = value,
            None => entries.push((name, value)),
        }
    }
    entries
        .into_iter()
        .map(|(name, value)| Key::new(name, Some(value), false))
        .collect()
}

/// The same for variables. New ones begin at index 11.
pub fn variables_with<'a>(changes: &[(&'a str, &'a str, &'a str)]) -> Vec<Variable<'a>> {
    let mut entries: Vec<(&'a str, &'a str, &'a str)> = QUIET_VARIABLES.to_vec();
    for &(component, name, value) in changes {
        let found = entries
            .iter()
            .position(|entry| entry.0 == component && entry.1 == name);
        match found {
            Some(index) => entries[index].2 = value,
            None => entries.push((component, name, value)),
        }
    }
    entries
        .into_iter()
        .map(|(component, name, value)| Variable::new(component, name, Some(value)))
        .collect()
}

/// Severity, code without `OCPP-`, name and place of each finding. `K` and `V` stand for all
/// keys and variables, `k3` and `v3` for one, `p0` for a connection profile, `S` for the
/// setup. `x2` is the count, `< k0` the other place.
pub fn found<const N: usize>(findings: &Findings<N>) -> String {
    assert_eq!(findings.dropped(), 0);
    let texts: Vec<String> = findings
        .iter()
        .map(|finding| {
            let mut text = format!(
                "{} {}",
                finding.severity,
                finding.kind.code().trim_start_matches("OCPP-")
            );
            if let Some(item) = finding.kind.item() {
                let is_old = matches!(finding.place, Place::Keys | Place::Key(_));
                text += &match (item.key(), item.variable()) {
                    (Some(key), _) if is_old => format!("({key})"),
                    (_, Some((component, name))) => format!("({component}.{name})"),
                    _ => String::from("(?)"),
                };
            }
            if let FindingKind::Unstated(fact) = finding.kind {
                text += &format!("({})", fact.name());
            }
            text += &format!(" {}", short(finding.place));
            if finding.count > 1 {
                text += &format!(" x{}", finding.count);
            }
            if let Some(place) = finding.related {
                text += &format!(" < {}", short(place));
            }
            text
        })
        .collect();
    texts.join(", ")
}

fn short(place: Place) -> String {
    match place {
        Place::Keys => String::from("K"),
        Place::Key(index) => format!("k{index}"),
        Place::Variables => String::from("V"),
        Place::Variable(index) => format!("v{index}"),
        Place::Profile(index) => format!("p{index}"),
        Place::Setup => String::from("S"),
        _ => String::from("?"),
    }
}

/// Findings of these keys.
pub fn in_keys(keys: &[Key<'_>], setup: &Setup<'_>) -> String {
    let findings: Findings<64> = audit_keys(keys, setup);
    found(&findings)
}

/// Findings of these variables and connection profiles.
pub fn in_variables(
    variables: &[Variable<'_>],
    profiles: &[ConnectionProfile<'_>],
    setup: &Setup<'_>,
) -> String {
    let findings: Findings<64> = audit_variables(variables, profiles, setup);
    found(&findings)
}
