//! No output contains a name or a value of the input.

use embedded_sec_ocpp_config_audit::{
    audit_both, Attribute, ConnectionProfile, Findings, Key, Mutability, Setup, Variable,
};
use std::collections::BTreeSet;

/// Every setting gets each of these values, cut at every length.
const VALUES: [&str; 6] = [
    "wss://hidden-user:hidden-pw@hidden-host.example/hidden-way",
    "ws://hidden-host.example/hidden-way",
    "hidden-cp-7391",
    "73914628",
    "FTP,hidden-list",
    "746869732d69732d68696464656e2d37",
];

const HIDDEN_NAMES: [&str; 3] = ["HiddenAcmeSecret", "HiddenAcmeCtrlr", "hidden\nname"];

const KEYS: [&str; 15] = [
    "SecurityProfile",
    "AuthorizationKey",
    "Authorization_Key",
    "CpoName",
    "AllowOfflineTxForUnknownId",
    "MaxEnergyOnInvalidId",
    "StopTransactionOnInvalidId",
    "SupportedFileTransferProtocols",
    "TransactionMessageAttempts",
    "WebSocketPingInterval",
    "ISO15118PnCEnabled",
    "HeartbeatInterval",
    HIDDEN_NAMES[0],
    HIDDEN_NAMES[1],
    HIDDEN_NAMES[2],
];

const VARIABLES: [(&str, &str); 18] = [
    ("SecurityCtrlr", "SecurityProfile"),
    ("SecurityCtrlr", "BasicAuthPassword"),
    ("SecurityCtrlr", "Identity"),
    ("SecurityCtrlr", "OrganizationName"),
    ("SecurityCtrlr", "CertificateEntries"),
    ("AuthCtrlr", "MasterPassGroupId"),
    ("AuthCacheCtrlr", "LifeTime"),
    ("OCPPCommCtrlr", "NetworkConfigurationPriority"),
    ("OCPPCommCtrlr", "ActiveNetworkProfile"),
    ("ClockCtrlr", "TimeSource"),
    ("NetworkConfiguration", "OcppCsmsUrl"),
    ("NetworkConfiguration", "SecurityProfile"),
    ("NetworkConfiguration", "VpnType"),
    ("NetworkConfiguration", "VpnKey"),
    ("NetworkConfiguration", "SimPin"),
    (HIDDEN_NAMES[1], HIDDEN_NAMES[0]),
    ("Modem", HIDDEN_NAMES[0]),
    ("SecurityCtrlr", HIDDEN_NAMES[2]),
];

/// Every run of 8 characters that must not appear. None of them may be a part of a code, a
/// message or a name of this crate.
fn forbidden() -> Vec<String> {
    let mut runs = Vec::new();
    for value in VALUES.iter().chain(&HIDDEN_NAMES) {
        // All values are ASCII.
        let value = value.to_ascii_lowercase();
        runs.extend((8..=value.len()).map(|end| value[end - 8..end].to_string()));
    }
    runs
}

fn output(value: &str) -> String {
    let keys = KEYS.map(|name| Key::new(name, Some(value), true));
    let variables = VARIABLES.map(|(component, name)| {
        Variable::new(component, name, Some(value))
            .with_component_instance(value)
            .with_mutability(Mutability::ReadOnly)
    });
    let others = [
        Variable::new("SecurityCtrlr", "BasicAuthPassword", Some(value))
            .with_variable_instance(value)
            .with_attribute(Attribute::Target),
        Variable::new("TxCtrlr", "MaxEnergyOnInvalidId", Some(value)).with_evse(73_914_628),
    ];
    let variables = [&variables[..], &others].concat();
    let profiles = [
        ConnectionProfile::new(73_914_628, value, 2).with_vpn(value),
        ConnectionProfile::new(1, value, 73_914_628),
    ];
    let setup = Setup::new()
        .with_identity(value)
        .with_authorization_key(value)
        .with_basic_auth_password(value)
        .with_central_system(value);
    let findings: Findings<128> = audit_both(&keys, &variables, &profiles, &setup);
    assert_eq!(findings.dropped(), 0);
    let mut output = format!("{keys:?}\n{variables:?}\n{profiles:?}\n{setup:?}\n{findings:#?}\n");
    for finding in findings.iter() {
        output += &format!("{finding}\n{finding:?}\n{}\n", finding.kind.code());
    }
    output.to_ascii_lowercase()
}

#[test]
fn nothing_leaks() {
    // Many inputs print the same, so each distinct output is searched once.
    let mut outputs = BTreeSet::new();
    for value in VALUES {
        for end in 0..=value.len() {
            outputs.insert(output(&value[..end]));
        }
    }
    let forbidden = forbidden();
    for output in &outputs {
        for run in &forbidden {
            assert!(!output.contains(run.as_str()), "{run:?} in {output:?}");
        }
    }
}

/// The search itself works: the names of settings are printed.
#[test]
fn names_of_the_standard_are_printed() {
    let output = output("73914628");
    for name in ["authorizationkey", "securityctrlr.basicauthpassword"] {
        assert!(output.contains(name), "{name}");
    }
}
