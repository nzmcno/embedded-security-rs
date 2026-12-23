//! Properties over arbitrary input.

mod common;

use common::{setup, PLAIN, TLS};
use embedded_sec_ocpp_config_audit::{
    audit_both, audit_keys, audit_variables, Attribute, ConnectionProfile, FindingKind, Findings,
    Key, Mutability, Place, Setup, Severity, Variable,
};
use proptest::prelude::*;

type RawKey = (String, Option<String>, bool);
type RawVariable = (
    (String, String),
    Option<String>,
    Option<&'static str>,
    (bool, bool),
);

/// Names that often mean something.
fn key_name() -> impl Strategy<Value = String> {
    let known = prop::sample::select(vec![
        "SecurityProfile", "AuthorizationKey", "CpoName", "LocalAuthorizeOffline",
        "LocalPreAuthorize", "AuthorizationCacheEnabled", "AllowOfflineTxForUnknownId",
        "StopTransactionOnInvalidId", "MaxEnergyOnInvalidId", "TransactionMessageAttempts",
        "SupportedFileTransferProtocols", "AllowCentralSystemTLSWildcards", "HeartbeatInterval",
        "ContractValidationOffline", "ISO15118PnCEnabled", "SecurityProfle", "AcmePassword",
    ]);
    prop_oneof![
        8 => known.prop_map(String::from),
        1 => any::<String>(),
    ]
}

fn variable_name() -> impl Strategy<Value = (String, String)> {
    let known = prop::sample::select(vec![
        ("SecurityCtrlr", "SecurityProfile"),
        ("SecurityCtrlr", "BasicAuthPassword"),
        ("SecurityCtrlr", "Identity"),
        ("SecurityCtrlr", "CertificateEntries"),
        ("AuthCtrlr", "LocalPreAuthorize"),
        ("AuthCacheCtrlr", "Enabled"),
        ("AuthCacheCtrlr", "LifeTime"),
        ("TxCtrlr", "MaxEnergyOnInvalidId"),
        ("OCPPCommCtrlr", "NetworkConfigurationPriority"),
        ("OCPPCommCtrlr", "ActiveNetworkProfile"),
        ("ClockCtrlr", "TimeSource"),
        ("NetworkConfiguration", "OcppCsmsUrl"),
        ("NetworkConfiguration", "SecurityProfile"),
        ("NetworkConfiguration", "VpnEnabled"),
        ("NetworkConfiguration", "VpnType"),
        ("AuthCtrl", "Enabled"),
        ("AcmeCtrlr", "Mode"),
    ]);
    prop_oneof![
        8 => known.prop_map(|(component, name)| (component.to_string(), name.to_string())),
        1 => any::<(String, String)>(),
    ]
}

fn value() -> impl Strategy<Value = Option<String>> {
    let known = prop::sample::select(vec![
        "true", "false", "0", "1", "2", "3", "4", "-1", "99999999999", "", "FTP,HTTPS", "1,2",
        "0,,1", "Heartbeat", "NTP", PLAIN, TLS, "IPSec", "PPTP", "****", "0011",
    ]);
    prop::option::weighted(
        0.9,
        prop_oneof![
            8 => known.prop_map(String::from),
            1 => any::<String>(),
        ],
    )
}

fn raw_keys() -> impl Strategy<Value = Vec<RawKey>> {
    prop::collection::vec((key_name(), value(), any::<bool>()), 0..40)
}

fn raw_variables() -> impl Strategy<Value = Vec<RawVariable>> {
    let slot = prop::option::of(prop::sample::select(vec!["0", "1", "2", "x"]));
    let flags = any::<(bool, bool)>();
    prop::collection::vec((variable_name(), value(), slot, flags), 0..40)
}

fn keys(raw: &[RawKey]) -> Vec<Key<'_>> {
    raw.iter()
        .map(|(name, value, read_only)| Key::new(name, value.as_deref(), *read_only))
        .collect()
}

fn variables(raw: &[RawVariable]) -> Vec<Variable<'_>> {
    raw.iter()
        .map(|((component, name), value, slot, (is_target, is_fixed))| {
            let mut variable = Variable::new(component, name, value.as_deref());
            if let Some(slot) = *slot {
                variable = variable.with_component_instance(slot);
            }
            if *is_target {
                variable = variable.with_attribute(Attribute::Target);
            }
            if *is_fixed {
                variable = variable.with_mutability(Mutability::ReadOnly);
            }
            variable
        })
        .collect()
}

proptest! {
    #[test]
    fn arbitrary_settings_never_panic(
        raw_keys in raw_keys(),
        raw_variables in raw_variables(),
        raw_profiles in prop::collection::vec((any::<i32>(), any::<String>(), -1..5), 0..20),
        password in any::<String>(),
        identity in any::<String>(),
    ) {
        let (keys, variables) = (keys(&raw_keys), variables(&raw_variables));
        let profiles: Vec<ConnectionProfile<'_>> = raw_profiles
            .iter()
            .map(|(slot, address, level)| ConnectionProfile::new(*slot, address, *level))
            .collect();
        let setup = Setup::new()
            .with_identity(&identity)
            .with_authorization_key(&password)
            .with_basic_auth_password(&password);

        let all: Findings<1024> = audit_both(&keys, &variables, &profiles, &setup);
        for finding in all.iter() {
            for place in [Some(finding.place), finding.related].into_iter().flatten() {
                let exists = match place {
                    Place::Key(index) => index < keys.len(),
                    Place::Variable(index) => index < variables.len(),
                    Place::Profile(index) => index < profiles.len(),
                    _ => true,
                };
                prop_assert!(exists);
            }
            prop_assert!(finding.count >= 1);
            prop_assert!(finding.kind.code().starts_with("OCPP-"));
        }
        let few: Findings<2> = audit_both(&keys, &variables, &profiles, &setup);
        prop_assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
        prop_assert_eq!(few.highest_severity(), all.highest_severity());
    }

    /// Whatever other keys there are, also a second one of the same name.
    #[test]
    fn a_weak_profile_is_never_overlooked(
        before in raw_keys(),
        after in raw_keys(),
        profile in prop::sample::select(vec!["0", "1", "", "4", "one"]),
    ) {
        let mut all = keys(&before);
        all.push(Key::new("SecurityProfile", Some(profile), false));
        all.extend(keys(&after));
        let findings: Findings<512> = audit_keys(&all, &setup().with_central_system(PLAIN));
        let is_found = findings.iter().any(|finding| {
            finding.severity == Severity::High
                && matches!(
                    finding.kind,
                    FindingKind::ProfileNone
                        | FindingKind::ProfileBasic
                        | FindingKind::ProfileUnclear
                )
        });
        prop_assert!(is_found);
    }

    /// One plain connection among others with TLS.
    #[test]
    fn a_weak_fallback_is_never_overlooked(strong in 1_usize..15, place in 0_usize..15) {
        let mut profiles = vec![ConnectionProfile::new(1, TLS, 2); strong];
        let place = place.min(strong);
        profiles.insert(place, ConnectionProfile::new(2, PLAIN, 1));
        let findings: Findings<64> = audit_variables(&[], &profiles, &setup());
        for kind in [FindingKind::FallbackWeaker, FindingKind::ProfileBasic] {
            let is_found = findings.iter().any(|finding| {
                finding.kind == kind
                    && finding.severity == Severity::High
                    && finding.place == Place::Profile(place)
            });
            prop_assert!(is_found);
        }
    }

    /// In both spellings of OCPP 1.6.
    #[test]
    fn the_identity_is_no_password(identity in "[A-Za-z0-9*_=:+|@.-]{1,40}") {
        let digits: String = identity.bytes().map(|byte| format!("{byte:02x}")).collect();
        for password in [&identity, &digits] {
            let setup = Setup::new().with_identity(&identity).with_authorization_key(password);
            let keys = [Key::new("SecurityProfile", Some("2"), false)];
            let findings: Findings<32> = audit_keys(&keys, &setup);
            prop_assert!(findings.contains(FindingKind::PasswordIdentity));
        }
    }

    /// Names and values outside of the standard influence nothing but their number.
    #[test]
    fn output_does_not_depend_on_vendor_keys(name in "[0-9]{1,20}", value in "[0-9]{0,20}") {
        let with = |name: &str, value: &str| -> Findings<32> {
            let name = format!("Acme{name}");
            audit_keys(&[Key::new(&name, Some(value), false)], &Setup::new())
        };
        prop_assert_eq!(with(&name, &value), with("1", "2"));
    }
}
