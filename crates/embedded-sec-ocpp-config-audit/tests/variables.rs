//! Rules for the variables of OCPP 2.x, connection profiles, and both versions together.

mod common;

use common::{
    found, in_variables, keys_with, setup, variables_with, PASSWORD, PLAIN, QUIET_PROFILE, TLS,
};
use embedded_sec_ocpp_config_audit::{
    audit_both, audit_variables, Attribute, ConnectionProfile, FindingKind, Findings, Key,
    Mutability, Place, Setup, Variable,
};

/// Findings of the quiet variables with these changes.
fn with(changes: &[(&str, &str, &str)]) -> String {
    in_variables(&variables_with(changes), &[QUIET_PROFILE], &setup())
}

/// Findings of the quiet variables with one more.
fn and(variable: Variable<'_>) -> String {
    let mut variables = variables_with(&[]);
    variables.push(variable);
    in_variables(&variables, &[QUIET_PROFILE], &setup())
}

/// Findings for this security profile, this order and these connection profiles.
fn connected(profile: &str, order: &str, profiles: &[ConnectionProfile<'_>]) -> String {
    let variables = variables_with(&[
        ("SecurityCtrlr", "SecurityProfile", profile),
        ("OCPPCommCtrlr", "NetworkConfigurationPriority", order),
    ]);
    in_variables(&variables, profiles, &setup())
}

#[test]
fn single_variables() {
    for (component, name, value, expected) in [
        ("SecurityCtrlr", "CertificateEntries", "0", "medium NO-ROOT v1"),
        ("AuthCtrlr", "Enabled", "false", "high AUTH-OFF v11"),
        ("AuthCtrlr", "Enabled", "true", ""),
        (
            "AuthCtrlr",
            "DisableRemoteAuthorization",
            "true",
            "low ONLY-LOCAL v11",
        ),
        ("AuthCtrlr", "MasterPassGroupId", "group", "info MASTER-PASS v11"),
        ("AuthCtrlr", "MasterPassGroupId", "", ""),
        (
            "AuthCtrlr",
            "OfflineTxForUnknownIdEnabled",
            "true",
            "medium UNKNOWN-OFFLINE v11",
        ),
        (
            "TxCtrlr",
            "TxBeforeAcceptedEnabled",
            "true",
            "low BEFORE-ACCEPTED v11",
        ),
        ("MonitoringCtrlr", "Enabled", "false", "info MONITORING-OFF v11"),
        ("ClockCtrlr", "TimeSource", "Heartbeat", "low CLOCK v10"),
        ("ClockCtrlr", "TimeSource", "Heartbeat,RealTimeClock", ""),
        (
            "ClockCtrlr",
            "TimeSource",
            "",
            "medium VALUE(ClockCtrlr.TimeSource) v10, low CLOCK v10",
        ),
        (
            "ClockCtrlr",
            "TimeSource",
            "Sundial,NTP",
            "medium VALUE(ClockCtrlr.TimeSource) v10",
        ),
        ("OCPPCommCtrlr", "ActiveNetworkProfile", "1", ""),
        (
            "OCPPCommCtrlr",
            "ActiveNetworkProfile",
            "x",
            "medium VALUE(OCPPCommCtrlr.ActiveNetworkProfile) v11",
        ),
        (
            "CustomizationCtrlr",
            "CustomImplementationEnabled",
            "true",
            "info VENDOR-ON v11",
        ),
        ("AcmeCtrlr", "Mode", "3", "info VENDOR v11"),
        ("AuthCtrl", "Enabled", "false", "medium NAME-SIMILAR(AuthCtrlr.Enabled) v11"),
        ("Modem", "AdminPassword", "hunter22", "medium VENDOR-SECRET v11"),
        ("Connector", "Available", "true", ""),
    ] {
        assert_eq!(
            with(&[(component, name, value)]),
            expected,
            "{component}.{name}={value}"
        );
    }
}

#[test]
fn cards_in_the_cache() {
    let cache = ("AuthCacheCtrlr", "Enabled", "true");
    assert_eq!(with(&[cache]), "low CACHE-LIFETIME v11");
    for (seconds, expected) in [
        ("86400", ""),
        ("2592000", ""),
        ("2592001", "low CACHE-LIFETIME v12"),
        (
            "0",
            "medium VALUE(AuthCacheCtrlr.LifeTime) v12, low CACHE-LIFETIME v12",
        ),
    ] {
        assert_eq!(
            with(&[cache, ("AuthCacheCtrlr", "LifeTime", seconds)]),
            expected,
            "{seconds}"
        );
    }
    // Nobody can charge with the cache alone.
    assert_eq!(
        with(&[cache, ("AuthCtrlr", "LocalAuthorizeOffline", "false")]),
        ""
    );
}

#[test]
fn connection_profiles() {
    let tls = ConnectionProfile::new(1, TLS, 2);
    let certificates = ConnectionProfile::new(1, TLS, 3);
    let second = ConnectionProfile::new(2, TLS, 2);
    let plain = ConnectionProfile::new(2, PLAIN, 1);
    let cases: &[(&str, &str, &[ConnectionProfile<'_>], &str)] = &[
        ("2", "1", &[tls], ""),
        (
            "2",
            "1,2",
            &[tls, plain],
            "high PROFILE-1 p1, high FALLBACK p1 < p0",
        ),
        ("2", "1", &[tls, plain], "info SLOT-SPARE p1"),
        ("2", "1,3,4", &[tls], "medium SLOT-MISSING v9 x2"),
        // An order that cannot be read excludes nothing.
        (
            "2",
            "1;2",
            &[tls, plain],
            "medium VALUE(OCPPCommCtrlr.NetworkConfigurationPriority) v9, high PROFILE-1 p1, \
             high FALLBACK p1 < p0",
        ),
        (
            "3",
            "1,2",
            &[certificates, second],
            "low ORGANIZATION V, low FALLBACK p1 < p0, info UNSTATED(station certificate) S",
        ),
        (
            "2",
            "1",
            &[ConnectionProfile::new(1, PLAIN, 2)],
            "high ADDRESS-PLAIN p0",
        ),
        (
            "2",
            "1",
            &[ConnectionProfile::new(1, "wss://a@csms.example.test", 2)],
            "medium ADDRESS-LOGIN p0",
        ),
        ("2", "1", &[], "low NO-CONNECTION-PROFILES V"),
        (
            "1",
            "1",
            &[tls],
            "high PROFILE-1 v0, medium PROFILE-CONTRADICTION v0",
        ),
    ];
    for (profile, order, profiles, expected) in cases {
        assert_eq!(connected(profile, order, profiles), *expected, "{profile} {order}");
    }
}

#[test]
fn the_active_connection_profile_has_the_security_profile() {
    let variables = variables_with(&[
        ("OCPPCommCtrlr", "NetworkConfigurationPriority", "1,2"),
        ("OCPPCommCtrlr", "ActiveNetworkProfile", "2"),
    ]);
    let profiles = [QUIET_PROFILE, ConnectionProfile::new(2, TLS, 1)];
    assert_eq!(
        in_variables(&variables, &profiles, &setup()),
        "medium PROFILE-CONTRADICTION v0, medium PROFILE-1 p1, medium ADDRESS-TLS p1, \
         high FALLBACK p1 < p0"
    );
}

#[test]
fn a_vpn_protects_if_it_encrypts() {
    let plain = ConnectionProfile::new(1, PLAIN, 1);
    for (kind, expected) in [
        ("IPSec", "medium PROFILE-1 p0"),
        ("IKEv2", "medium PROFILE-1 p0"),
        ("PPTP", "high PROFILE-1 p0, medium VPN-WEAK p0"),
        (
            "WireGuard",
            "high PROFILE-1 p0, medium VALUE(NetworkConfiguration.VpnType) p0",
        ),
    ] {
        assert_eq!(connected("1", "1", &[plain.with_vpn(kind)]), expected, "{kind}");
    }
    assert_eq!(
        connected("2", "1", &[QUIET_PROFILE.with_vpn("L2TP")]),
        "low VPN-WEAK p0"
    );
}

#[test]
fn a_missing_security_profile() {
    let variables = variables_with(&[]);
    assert_eq!(
        in_variables(&variables[1..], &[QUIET_PROFILE], &setup()),
        "low MISSING(SecurityCtrlr.SecurityProfile) V"
    );
    let setup = setup().with_central_system(PLAIN);
    assert_eq!(
        in_variables(&variables[1..], &[], &setup),
        "high PROFILE-MISSING V, low NO-CONNECTION-PROFILES V"
    );
    assert_eq!(in_variables(&[], &[], &setup), "high NO-SETTINGS V");
}

#[test]
fn connection_profiles_as_variables() {
    let slot = |name, value| {
        Variable::new("NetworkConfiguration", name, Some(value)).with_component_instance("1")
    };
    let find = |more: &[Variable<'_>]| {
        let mut variables = variables_with(&[]);
        variables.extend_from_slice(more);
        in_variables(&variables, &[], &setup())
    };
    let (address, profile) = (slot("OcppCsmsUrl", TLS), slot("SecurityProfile", "2"));
    assert_eq!(find(&[address, profile]), "");
    assert_eq!(find(&[profile]), "info ADDRESS-MISSING v11");
    assert_eq!(
        find(&[address]),
        "medium PROFILE-CONTRADICTION v0, medium PROFILE-MISSING v11"
    );
    assert_eq!(
        find(&[address, profile, slot("VpnKey", "0011")]),
        "medium SECRET-READABLE(NetworkConfiguration.VpnKey) v13"
    );
    // A VPN that is off protects nothing.
    let plain = [
        slot("OcppCsmsUrl", PLAIN),
        slot("SecurityProfile", "1"),
        slot("VpnType", "IPSec"),
        slot("VpnEnabled", "false"),
    ];
    assert_eq!(
        find(&plain),
        "medium PROFILE-CONTRADICTION v0, high PROFILE-1 v12"
    );
}

#[test]
fn passwords() {
    let password = |value, mutability| {
        and(Variable::new("SecurityCtrlr", "BasicAuthPassword", value).with_mutability(mutability))
    };
    let readable = "SECRET-READABLE(SecurityCtrlr.BasicAuthPassword) v11";
    assert_eq!(password(None, Mutability::WriteOnly), "");
    assert_eq!(password(None, Mutability::ReadWrite), format!("medium {readable}"));
    assert_eq!(
        password(None, Mutability::ReadOnly),
        format!("medium {readable}, low PASSWORD-FIXED v11")
    );
    assert_eq!(
        password(Some(PASSWORD), Mutability::WriteOnly),
        format!("high {readable}")
    );
    // The first half of the password.
    assert_eq!(
        with(&[("SecurityCtrlr", "Identity", &PASSWORD[..8])]),
        "high PASSWORD-IDENTITY V"
    );
    let short = setup().with_basic_auth_password(&PASSWORD[..15]);
    assert_eq!(
        in_variables(&variables_with(&[]), &[QUIET_PROFILE], &short),
        "high PASSWORD-SHORT V"
    );
}

#[test]
fn only_the_value_in_use_is_judged() {
    let stop = Variable::new("TxCtrlr", "StopTxOnEVSideDisconnect", Some("false"));
    assert_eq!(
        and(stop.with_attribute(Attribute::Target)),
        "info NOT-ACTUAL(TxCtrlr.StopTxOnEVSideDisconnect) v11"
    );
    assert_eq!(
        and(stop),
        "medium REPEATED(TxCtrlr.StopTxOnEVSideDisconnect) v11 < v6, medium UNPLUGGED v11"
    );
    // A password must not be readable in any attribute.
    let password = Variable::new("SecurityCtrlr", "BasicAuthPassword", Some("0011"));
    assert_eq!(
        and(password.with_attribute(Attribute::Target)),
        "info NOT-ACTUAL(SecurityCtrlr.BasicAuthPassword) v11, \
         medium SECRET-READABLE(SecurityCtrlr.BasicAuthPassword) v11"
    );
    // Another charging point has settings of its own.
    assert_eq!(and(stop.with_evse(2)), "medium UNPLUGGED v11");
    assert_eq!(
        and(stop.with_evse(2).with_connector(1)),
        "medium UNPLUGGED v11"
    );
}

#[test]
fn attempts_for_other_messages_do_not_matter() {
    let attempts = Variable::new("OCPPCommCtrlr", "MessageAttempts", Some("0"));
    assert_eq!(and(attempts.with_variable_instance("Other")), "");
    assert_eq!(
        and(attempts.with_variable_instance("TransactionEvent")),
        "low NO-REPEATS v11"
    );
}

#[test]
fn missing_variables() {
    let variables = [Variable::new("SecurityCtrlr", "SecurityProfile", Some("2"))];
    assert_eq!(
        in_variables(&variables, &[QUIET_PROFILE], &setup()),
        "low MISSING(SecurityCtrlr.CertificateEntries) V, \
         low MISSING(AuthCtrlr.LocalAuthorizeOffline) V, \
         low MISSING(AuthCtrlr.LocalPreAuthorize) V, \
         low MISSING(AuthCtrlr.AuthorizeRemoteStart) V, \
         low MISSING(TxCtrlr.StopTxOnInvalidId) V, \
         low MISSING(TxCtrlr.StopTxOnEVSideDisconnect) V, \
         low MISSING(OCPPCommCtrlr.FileTransferProtocols) V, \
         low MISSING(OCPPCommCtrlr.MessageAttempts) V, \
         low MISSING(OCPPCommCtrlr.NetworkConfigurationPriority) V, \
         low MISSING(ClockCtrlr.TimeSource) V"
    );
}

#[test]
fn both_versions() {
    let find = |keys: &[Key<'_>], variables: &[Variable<'_>]| {
        let findings: Findings<64> = audit_both(keys, variables, &[QUIET_PROFILE], &setup());
        found(&findings)
    };
    let (keys, variables) = (keys_with(&[]), variables_with(&[]));
    assert_eq!(find(&keys, &variables), "");
    assert_eq!(
        find(
            &keys_with(&[
                ("SecurityProfile", "1"),
                ("StopTransactionOnInvalidId", "false"),
                ("MaxEnergyOnInvalidId", "0"),
            ]),
            &variables_with(&[("TxCtrlr", "MaxEnergyOnInvalidId", "100")]),
        ),
        "medium PROFILE-1 k0, medium ADDRESS-TLS S, info INVALID-ENERGY v11, \
         medium VERSIONS-DIFFER(SecurityProfile) k0 < v0, \
         low VERSIONS-DIFFER(StopTransactionOnInvalidId) k4 < v5, \
         low VERSIONS-DIFFER(MaxEnergyOnInvalidId) k7 < v11"
    );
    // One of them is judged even if the other one is missing.
    assert_eq!(find(&[], &variables), "high NO-SETTINGS K");
}

#[test]
fn no_more_than_sixteen_connection_profiles() {
    let profiles = [QUIET_PROFILE; 17];
    let findings: Findings<4> =
        audit_variables(&variables_with(&[]), &profiles, &Setup::new());
    let first = findings.iter().next().copied();
    assert_eq!(
        first.map(|finding| (finding.kind, finding.place)),
        Some((FindingKind::TooManyProfiles, Place::Profile(16)))
    );
}
