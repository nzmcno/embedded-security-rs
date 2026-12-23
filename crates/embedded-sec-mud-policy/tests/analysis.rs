//! Every finding, each with a file that has exactly one problem where possible.

use embedded_sec_mud_policy::{
    Ace, Acl, AclType, Action, Defect, Direction, EntryRef, Finding, IpFamily, IpMatch, L4Match,
    Limit, MudFile, MudMatch, PortMatch, Severity, MAX_ACLS,
};
use Direction::{FromDevice, ToDevice};

const URL: &str = "https://lighting.example.com/bulb-a";
const DATE: &str = "2026-01-28T11:20:51+01:00";
const LOCAL: MudMatch<'static> = MudMatch::new().with_local_networks();
const ENTRY: EntryRef = EntryRef { acl: 0, ace: 0 };

const CLEAN_ACES: &[Ace<'static>] = &[Ace::new("e", Action::Accept).with_mud(LOCAL)];
const CLEAN_ACLS: &[Acl<'static>] = &[Acl::new("l", None, CLEAN_ACES)];

/// A file without findings.
const CLEAN: MudFile<'static> = with_header(MudFile::new(1, URL, DATE, true));

const fn with_header(file: MudFile<'static>) -> MudFile<'static> {
    file.with_signature("https://lighting.example.com/bulb-a.p7s")
        .with_from_device_policy(&["l"])
        .with_to_device_policy(&["l"])
        .with_acls(CLEAN_ACLS)
}

fn findings<'a>(file: &MudFile<'a>) -> Vec<Finding<'a>> {
    let mut found = Vec::new();
    file.analyze(|finding| found.push(finding));
    found
}

/// Checks the findings for one entry that applies from the device only. The empty
/// `to-device-policy` is left out of the comparison.
#[track_caller]
fn expect_entry(ace: Ace<'_>, expected: &[Finding<'_>]) {
    let aces = [ace];
    let acls = [Acl::new("l", None, &aces)];
    let file = CLEAN.with_to_device_policy(&[]).with_acls(&acls);
    let found = findings(&file);
    assert_eq!(
        found.first(),
        Some(&Finding::EmptyPolicy {
            direction: ToDevice
        })
    );
    assert_eq!(&found[1..], expected);
}

#[test]
fn clean_file_has_no_findings() {
    assert!(findings(&CLEAN).is_empty());
}

#[test]
fn header_findings() {
    let sixty = "x".repeat(60);
    let sixty_one = "x".repeat(61);
    // Characters count, not bytes.
    let umlauts = "ü".repeat(60);
    for (file, expected) in [
        (
            with_header(MudFile::new(2, URL, DATE, true)),
            Some(Finding::UnsupportedVersion { version: 2 }),
        ),
        (
            with_header(MudFile::new(0, URL, DATE, true)),
            Some(Finding::UnsupportedVersion { version: 0 }),
        ),
        (
            with_header(MudFile::new(1, "http://lighting.example.com/x", DATE, true)),
            Some(Finding::MudUrlNotHttps),
        ),
        (
            with_header(MudFile::new(1, "https:///bulb-a", DATE, true)),
            Some(Finding::MudUrlInvalid),
        ),
        (
            with_header(MudFile::new(1, URL, "yesterday", true)),
            Some(Finding::InvalidLastUpdate),
        ),
        (
            with_header(MudFile::new(1, URL, DATE, false)),
            Some(Finding::NotSupported),
        ),
        (
            CLEAN.with_cache_validity(0),
            Some(Finding::CacheValidityOutOfRange { hours: 0 }),
        ),
        (
            CLEAN.with_cache_validity(1),
            Some(Finding::CacheValidityShort { hours: 1 }),
        ),
        (
            CLEAN.with_cache_validity(23),
            Some(Finding::CacheValidityShort { hours: 23 }),
        ),
        (CLEAN.with_cache_validity(24), None),
        (CLEAN.with_cache_validity(168), None),
        (
            CLEAN.with_cache_validity(169),
            Some(Finding::CacheValidityOutOfRange { hours: 169 }),
        ),
        (CLEAN.with_systeminfo(&sixty), None),
        (CLEAN.with_systeminfo(&umlauts), None),
        (
            CLEAN.with_systeminfo(&sixty_one),
            Some(Finding::SystemInfoTooLong),
        ),
        (
            CLEAN.with_signature("http://lighting.example.com/x.p7s"),
            Some(Finding::SignatureNotHttps),
        ),
        (CLEAN.with_signature("x.p7s"), Some(Finding::SignatureNotHttps)),
        (CLEAN.with_signature("HTTPS://Lighting.Example.com/x.p7s"), None),
        (
            CLEAN.with_signature("https://cdn.example.com/x.p7s"),
            Some(Finding::SignatureOtherAuthority),
        ),
        (
            CLEAN.with_extensions(&["ietf-mud-tls"]),
            Some(Finding::ExtensionNotEvaluated {
                name: "ietf-mud-tls",
            }),
        ),
    ] {
        assert_eq!(findings(&file), Vec::from_iter(expected), "{file:?}");
    }
}

#[test]
fn missing_signature_reference() {
    let file = MudFile::new(1, URL, DATE, true)
        .with_from_device_policy(&["l"])
        .with_to_device_policy(&["l"])
        .with_acls(CLEAN_ACLS);
    assert_eq!(findings(&file), [Finding::SignatureMissing]);
}

#[test]
fn policy_findings() {
    let direction = FromDevice;
    assert_eq!(
        findings(&CLEAN.with_from_device_policy(&[])),
        [Finding::EmptyPolicy { direction }]
    );
    // Lists without entries allow as little as no list.
    let acls = [
        Acl::new("l", None, CLEAN_ACES),
        Acl::new("a", None, &[]),
        Acl::new("b", None, &[]),
    ];
    let file = CLEAN.with_acls(&acls);
    assert_eq!(
        findings(&file.with_from_device_policy(&["a", "b"])),
        [Finding::EmptyPolicy { direction }]
    );
    // "b" is not used here. One list with entries is enough.
    assert_eq!(
        findings(&file.with_from_device_policy(&["a", "l"])),
        [Finding::UnreferencedAcl { acl: 2 }]
    );
    assert_eq!(
        findings(&CLEAN.with_from_device_policy(&["l", "gone"])),
        [Finding::MissingAcl {
            direction,
            name: "gone"
        }]
    );
    assert_eq!(
        findings(&CLEAN.with_from_device_policy(&["l", "l"])),
        [Finding::RepeatedReference {
            direction,
            name: "l"
        }]
    );
}

#[test]
fn list_findings() {
    let acls = [
        Acl::new("l", None, CLEAN_ACES),
        Acl::new("spare", None, CLEAN_ACES),
    ];
    assert_eq!(
        findings(&CLEAN.with_acls(&acls)),
        [Finding::UnreferencedAcl { acl: 1 }]
    );

    let acls = [Acl::new("l", None, CLEAN_ACES), Acl::new("l", None, &[])];
    assert_eq!(
        findings(&CLEAN.with_acls(&acls)),
        [Finding::DuplicateAclName { acl: 1 }]
    );

    let acls = [Acl::new("l", Some(AclType::Other("eth-acl-type")), CLEAN_ACES)];
    assert_eq!(
        findings(&CLEAN.with_acls(&acls)),
        [Finding::UnsupportedAclType { acl: 0 }]
    );
}

#[test]
fn opposing_lists_without_defined_order() {
    let drop = [Ace::new("d", Action::Drop).with_mud(LOCAL)];
    let names = ["l", "drop"];
    let order = Finding::OrderUnspecified {
        direction: FromDevice,
        name: "drop",
    };
    for (accept_type, drop_type, reported) in [
        (None, None, true),
        (Some(AclType::Ipv4), Some(AclType::Ipv4), true),
        (None, Some(AclType::Ipv6), true),
        (Some(AclType::Ipv4), Some(AclType::Ipv6), false),
    ] {
        let acls = [
            Acl::new("l", accept_type, CLEAN_ACES),
            Acl::new("drop", drop_type, &drop),
        ];
        let file = CLEAN.with_from_device_policy(&names).with_acls(&acls);
        let expected = if reported { vec![order] } else { Vec::new() };
        assert_eq!(findings(&file), expected, "{accept_type:?} {drop_type:?}");
    }
    // Two accepting lists give the same result in any order.
    let acls = [Acl::new("l", None, CLEAN_ACES), Acl::new("drop", None, CLEAN_ACES)];
    let file = CLEAN.with_from_device_policy(&names).with_acls(&acls);
    assert!(findings(&file).is_empty());
}

#[test]
fn defects() {
    let entry = ENTRY;
    let base = Ace::new("e", Action::Accept).with_mud(LOCAL);
    let v4 = IpMatch::new(IpFamily::V4);
    let udp = |destination| L4Match::Udp {
        source: None,
        destination,
    };
    let defect = |defect| Finding::UnusableEntry { entry, defect };

    expect_entry(
        base.with_ip(v4.with_destination("2001:db8::/32".parse().unwrap())),
        &[defect(Defect::FamilyConflict), Finding::IpAddressUsed { entry }],
    );
    expect_entry(
        base.with_ip(v4.with_protocol(6)).with_l4(udp(None)),
        &[defect(Defect::ProtocolConflict)],
    );
    expect_entry(
        base.with_l4(udp(Some(PortMatch::Range { lower: 2, upper: 1 }))),
        &[defect(Defect::InvertedPortRange)],
    );
    expect_entry(
        base.with_l4(udp(Some(PortMatch::Range { lower: 2, upper: 2 }))),
        &[],
    );
    expect_entry(
        base.with_ip(v4.with_destination_dns("")),
        &[defect(Defect::EmptyName)],
    );
    expect_entry(
        Ace::new("e", Action::Accept).with_mud(MudMatch::new().with_model("")),
        &[defect(Defect::EmptyName)],
    );
}

#[test]
fn entry_findings() {
    let entry = ENTRY;
    let direction = FromDevice;
    let accept = Ace::new("e", Action::Accept).with_mud(LOCAL);
    let v4 = IpMatch::new(IpFamily::V4);

    expect_entry(
        accept.with_unsupported_match("dscp"),
        &[Finding::UnsupportedMatch {
            entry,
            name: "dscp",
        }],
    );
    expect_entry(
        Ace::new("e", Action::Other("example:mirror")),
        &[Finding::UnsupportedAction {
            entry,
            name: "example:mirror",
        }],
    );
    expect_entry(
        Ace::new("e", Action::Reject),
        &[Finding::RejectAction { entry }],
    );
    expect_entry(
        accept.with_mud(LOCAL.with_my_controller()),
        &[Finding::CombinedAbstractions { entry }],
    );
    expect_entry(
        accept.with_ip(v4.with_destination("192.0.2.0/24".parse().unwrap())),
        &[Finding::IpAddressUsed { entry }],
    );
    // An address in place of a name is an address all the same.
    for host in ["198.51.100.5", "2001:db8::5", "fe80::5%eth0"] {
        expect_entry(
            accept.with_ip(v4.with_destination_dns(host)),
            &[Finding::IpAddressUsed { entry }],
        );
        expect_entry(
            Ace::new("e", Action::Accept).with_mud(MudMatch::new().with_manufacturer(host)),
            &[Finding::IpAddressUsed { entry }],
        );
    }
    // Source is the Thing in the from-device policy.
    expect_entry(
        accept.with_ip(v4.with_source("192.0.2.0/24".parse().unwrap())),
        &[
            Finding::IpAddressUsed { entry },
            Finding::ThingSideNetwork { entry, direction },
        ],
    );
    expect_entry(
        accept.with_ip(v4.with_source_dns("a.example.com")),
        &[Finding::ThingSideDnsName { entry, direction }],
    );
}

#[test]
fn a_list_used_in_both_directions_is_checked_for_both() {
    let aces = [Ace::new("e", Action::Accept)
        .with_ip(IpMatch::new(IpFamily::V4).with_destination_dns("a.example.com"))];
    let acls = [Acl::new("l", None, &aces)];
    // Fine from the device; to the device the destination is the Thing itself, and nothing
    // limits the peer.
    assert_eq!(
        findings(&CLEAN.with_acls(&acls)),
        [
            Finding::ThingSideDnsName {
                entry: ENTRY,
                direction: ToDevice
            },
            Finding::BroadAccept {
                entry: ENTRY,
                direction: ToDevice
            },
        ]
    );
}

#[test]
fn broad_entries() {
    let entry = ENTRY;
    let direction = FromDevice;
    let accept = Ace::new("e", Action::Accept);
    let v4 = IpMatch::new(IpFamily::V4);
    let tcp = |destination| L4Match::Tcp {
        source: None,
        destination,
        direction_initiated: None,
    };
    let broad = [Finding::BroadAccept { entry, direction }];
    let any_remote = [Finding::AnyRemoteAccept { entry, direction }];

    expect_entry(accept, &broad);
    expect_entry(accept.with_ip(v4), &broad);
    expect_entry(accept.with_ip(v4.with_protocol(17)), &broad);
    expect_entry(accept.with_l4(tcp(None)), &broad);
    expect_entry(accept.with_l4(tcp(Some(PortMatch::Gte(0)))), &broad);
    expect_entry(
        accept.with_ip(v4.with_destination("0.0.0.0/0".parse().unwrap())),
        &[Finding::IpAddressUsed { entry }, broad[0]],
    );

    // The same written differently: almost all ports, or a large part of all addresses.
    let range = |lower, upper| PortMatch::Range { lower, upper };
    for ports in [
        range(1, 65_535),
        range(0, 32_768),
        PortMatch::Neq(0),
        PortMatch::Gte(1024),
        PortMatch::Lte(65_534),
    ] {
        expect_entry(accept.with_l4(tcp(Some(ports))), &broad);
    }
    for ports in [range(0, 32_767), PortMatch::Gte(32_768), PortMatch::Lte(1023)] {
        expect_entry(accept.with_l4(tcp(Some(ports))), &any_remote);
    }
    let v6 = IpMatch::new(IpFamily::V6);
    let address = Finding::IpAddressUsed { entry };
    for ip in [
        v4.with_destination("0.0.0.0/1".parse().unwrap()),
        v4.with_destination("128.0.0.0/1".parse().unwrap()),
        v6.with_destination("2000::/3".parse().unwrap()),
    ] {
        expect_entry(accept.with_ip(ip), &[address, broad[0]]);
    }
    for ip in [
        v4.with_destination("224.0.0.0/4".parse().unwrap()),
        v6.with_destination("fc00::/7".parse().unwrap()),
    ] {
        expect_entry(accept.with_ip(ip), &[address]);
    }

    expect_entry(accept.with_l4(tcp(Some(PortMatch::Eq(631)))), &any_remote);
    expect_entry(accept.with_ip(v4.with_protocol(47)), &any_remote);
    expect_entry(
        accept.with_l4(L4Match::Icmp {
            icmp_type: None,
            code: None,
        }),
        &any_remote,
    );

    expect_entry(Ace::new("e", Action::Drop), &[]);
    expect_entry(accept.with_mud(MudMatch::new().with_my_controller()), &[]);
    expect_entry(accept.with_ip(v4.with_destination_dns("a.example.com")), &[]);
}

#[test]
fn a_large_file_is_reported_and_not_examined() {
    let acls = [Acl::new("x", None, &[]); MAX_ACLS + 1];
    assert_eq!(
        findings(&CLEAN.with_acls(&acls)),
        [Finding::LimitExceeded { limit: Limit::Acls }]
    );
}

#[test]
fn codes_are_unique_and_shown() {
    let entry = ENTRY;
    let direction = ToDevice;
    let name = "n\n";
    let all = [
        Finding::UnsupportedVersion { version: 2 },
        Finding::MudUrlNotHttps,
        Finding::MudUrlInvalid,
        Finding::InvalidLastUpdate,
        Finding::CacheValidityOutOfRange { hours: 0 },
        Finding::CacheValidityShort { hours: 1 },
        Finding::NotSupported,
        Finding::SystemInfoTooLong,
        Finding::SignatureMissing,
        Finding::SignatureNotHttps,
        Finding::SignatureOtherAuthority,
        Finding::ExtensionNotEvaluated { name },
        Finding::LimitExceeded { limit: Limit::Aces },
        Finding::EmptyPolicy { direction },
        Finding::MissingAcl { direction, name },
        Finding::RepeatedReference { direction, name },
        Finding::OrderUnspecified { direction, name },
        Finding::DuplicateAclName { acl: 0 },
        Finding::UnreferencedAcl { acl: 0 },
        Finding::UnsupportedAclType { acl: 0 },
        Finding::UnusableEntry {
            entry,
            defect: Defect::EmptyName,
        },
        Finding::ThingSideDnsName { entry, direction },
        Finding::ThingSideNetwork { entry, direction },
        Finding::UnsupportedMatch { entry, name },
        Finding::UnsupportedAction { entry, name },
        Finding::RejectAction { entry },
        Finding::IpAddressUsed { entry },
        Finding::CombinedAbstractions { entry },
        Finding::BroadAccept { entry, direction },
        Finding::AnyRemoteAccept { entry, direction },
    ];
    for (index, finding) in all.iter().enumerate() {
        assert_eq!(finding.code(), format!("MUD-{:03}", index + 1));
        let shown = finding.to_string();
        assert!(shown.starts_with(finding.code()));
        assert!(!shown.contains('\n'), "{shown:?}");
    }
    assert_eq!(Finding::MudUrlNotHttps.severity(), Severity::Error);
    assert_eq!(Finding::SignatureMissing.severity(), Severity::Warning);
    assert_eq!(Finding::RejectAction { entry }.severity(), Severity::Info);
}
