//! Integration tests through the public API. All identifiers are synthetic:
//! UUIDs are all-zero except the last digit, addresses are RFC 1918 or the
//! RFC 5737 documentation range 203.0.113.0/24.

use embedded_sec_ssdp_observation::{
    validate, DeviceInventory, Error, FindingKind, KnownHeader, MessageKind, ObserveOutcome,
    ParseLimits, Report, SsdpMessage, SsdpPolicy,
};
use proptest::prelude::*;

const ALIVE: &str = "NOTIFY * HTTP/1.1\r\n\
HOST: 239.255.255.250:1900\r\n\
CACHE-CONTROL: max-age=1800\r\n\
LOCATION: http://192.168.1.20:8080/desc.xml\r\n\
NT: upnp:rootdevice\r\n\
NTS: ssdp:alive\r\n\
SERVER: SynthOS/1.0 UPnP/2.0 SynthDevice/0.1\r\n\
USN: uuid:00000000-0000-4000-8000-000000000001::upnp:rootdevice\r\n\
BOOTID.UPNP.ORG: 1\r\n\
CONFIGID.UPNP.ORG: 7\r\n\
\r\n";

const BYEBYE: &str = "NOTIFY * HTTP/1.1\r\n\
HOST: 239.255.255.250:1900\r\n\
NT: upnp:rootdevice\r\n\
NTS: ssdp:byebye\r\n\
USN: uuid:00000000-0000-4000-8000-000000000001::upnp:rootdevice\r\n\
BOOTID.UPNP.ORG: 1\r\n\
CONFIGID.UPNP.ORG: 7\r\n\
\r\n";

const RESPONSE: &str = "HTTP/1.1 200 OK\r\n\
CACHE-CONTROL: max-age=1800\r\n\
EXT:\r\n\
LOCATION: http://10.0.0.5/desc.xml\r\n\
SERVER: SynthOS/1.0 UPnP/1.0 SynthDevice/0.1\r\n\
ST: urn:schemas-upnp-org:device:Basic:1\r\n\
USN: uuid:00000000-0000-4000-8000-000000000002::urn:schemas-upnp-org:device:Basic:1\r\n\
\r\n";

const MSEARCH: &str = "M-SEARCH * HTTP/1.1\r\n\
HOST: 239.255.255.250:1900\r\n\
MAN: \"ssdp:discover\"\r\n\
MX: 2\r\n\
ST: ssdp:all\r\n\
\r\n";

fn parse(s: &str) -> SsdpMessage<'_, 32> {
    SsdpMessage::parse(s.as_bytes(), &ParseLimits::new()).expect("fixture parses")
}

fn findings(s: &str, policy: &SsdpPolicy) -> (Vec<FindingKind>, Report) {
    let msg = parse(s);
    let mut v = Vec::new();
    let report = validate(&msg, policy, |f| v.push(f.kind));
    (v, report)
}

/// Replaces the first line starting with `prefix` by `replacement`
/// (an empty replacement removes the line).
fn edit(s: &str, prefix: &str, replacement: &str) -> String {
    let mut out = String::new();
    let mut done = false;
    for line in s.split_inclusive("\r\n") {
        if !done && line.starts_with(prefix) {
            done = true;
            if !replacement.is_empty() {
                out.push_str(replacement);
                out.push_str("\r\n");
            }
        } else {
            out.push_str(line);
        }
    }
    out
}

#[test]
fn valid_fixtures_have_no_findings() {
    let strict = SsdpPolicy::new().with_require_uda11_headers(true);
    for fixture in [ALIVE, BYEBYE] {
        let (f, r) = findings(fixture, &strict);
        assert!(f.is_empty(), "{f:?}");
        assert_eq!(r.findings, 0);
        assert_eq!(r.highest, None);
    }
    for fixture in [RESPONSE, MSEARCH] {
        let (f, _) = findings(fixture, &SsdpPolicy::new());
        assert!(f.is_empty(), "{f:?}");
    }
}

#[test]
fn kinds_are_classified() {
    assert_eq!(parse(ALIVE).kind(), MessageKind::Notify);
    assert_eq!(parse(MSEARCH).kind(), MessageKind::MSearch);
    assert_eq!(parse(RESPONSE).kind(), MessageKind::Response { status: 200 });
}

#[test]
fn missing_mandatory_headers_per_type() {
    let (f, _) = findings(&edit(RESPONSE, "USN:", ""), &SsdpPolicy::new());
    assert_eq!(f, [FindingKind::MissingHeader(KnownHeader::Usn)]);

    let (f, _) = findings(&edit(ALIVE, "LOCATION:", ""), &SsdpPolicy::new());
    assert_eq!(f, [FindingKind::MissingHeader(KnownHeader::Location)]);

    let (f, _) = findings(&edit(MSEARCH, "MX:", ""), &SsdpPolicy::new());
    assert_eq!(f, [FindingKind::MissingHeader(KnownHeader::Mx)], "multicast M-SEARCH needs MX");

    let unicast = edit(edit(MSEARCH, "MX:", "").as_str(), "HOST:", "HOST: 192.168.1.20:1900");
    let (f, _) = findings(&unicast, &SsdpPolicy::new());
    assert!(f.is_empty(), "unicast M-SEARCH may omit MX: {f:?}");
}

#[test]
fn uda11_headers_only_when_required() {
    let no_ids = edit(edit(ALIVE, "BOOTID", "").as_str(), "CONFIGID", "");
    let (f, _) = findings(&no_ids, &SsdpPolicy::new());
    assert!(f.is_empty());
    let (f, _) = findings(&no_ids, &SsdpPolicy::new().with_require_uda11_headers(true));
    assert_eq!(
        f,
        [
            FindingKind::MissingHeader(KnownHeader::BootId),
            FindingKind::MissingHeader(KnownHeader::ConfigId)
        ]
    );
}

#[test]
fn man_must_be_quoted() {
    let (f, _) = findings(&edit(MSEARCH, "MAN:", "MAN: ssdp:discover"), &SsdpPolicy::new());
    assert_eq!(f, [FindingKind::ManInvalid]);
}

#[test]
fn max_age_policy_bounds() {
    let p = SsdpPolicy::new();
    let at_min = edit(ALIVE, "CACHE-CONTROL:", "CACHE-CONTROL: max-age=1800");
    assert!(findings(&at_min, &p).0.is_empty());
    let below = edit(ALIVE, "CACHE-CONTROL:", "CACHE-CONTROL: max-age=1799");
    assert_eq!(findings(&below, &p).0, [FindingKind::MaxAgeOutOfPolicy(1799)]);
    let above = edit(ALIVE, "CACHE-CONTROL:", "CACHE-CONTROL: max-age=86401");
    assert_eq!(findings(&above, &p).0, [FindingKind::MaxAgeOutOfPolicy(86401)]);
    let invalid = edit(ALIVE, "CACHE-CONTROL:", "CACHE-CONTROL: no-cache");
    assert_eq!(findings(&invalid, &p).0, [FindingKind::CacheControlInvalid]);
}

#[test]
fn location_checks() {
    let p = SsdpPolicy::new();
    let public = edit(ALIVE, "LOCATION:", "LOCATION: http://203.0.113.5/desc.xml");
    assert_eq!(findings(&public, &p).0, [FindingKind::LocationNonPrivate]);
    assert!(findings(&public, &p.with_flag_non_private_location(false)).0.is_empty());

    let ftp = edit(ALIVE, "LOCATION:", "LOCATION: ftp://192.168.1.20/desc.xml");
    assert_eq!(findings(&ftp, &p).0, [FindingKind::LocationInvalid]);

    let name = edit(ALIVE, "LOCATION:", "LOCATION: http://device.local/desc.xml");
    assert_eq!(findings(&name, &p).0, [FindingKind::LocationHostname]);

    let v6 = edit(ALIVE, "LOCATION:", "LOCATION: http://[fe80::1]/desc.xml");
    assert_eq!(findings(&v6, &p).0, [FindingKind::LocationIpv6NotChecked]);

    // "http://10.0.0.1/" is 16 octets; limit 16 passes, limit 15 fails.
    let short = edit(ALIVE, "LOCATION:", "LOCATION: http://10.0.0.1/");
    assert!(findings(&short, &p.with_max_location_len(16)).0.is_empty());
    assert_eq!(
        findings(&short, &p.with_max_location_len(15)).0,
        [FindingKind::LocationTooLong(16)]
    );
}

#[test]
fn usn_checks() {
    let p = SsdpPolicy::new();
    let bad = edit(ALIVE, "USN:", "USN: foo");
    assert_eq!(findings(&bad, &p).0, [FindingKind::UsnMalformed]);
    let mismatch = edit(
        ALIVE,
        "USN:",
        "USN: uuid:00000000-0000-4000-8000-000000000001::urn:schemas-upnp-org:device:Basic:1",
    );
    assert_eq!(findings(&mismatch, &p).0, [FindingKind::UsnTypeMismatch]);
    let nonstandard = edit(ALIVE, "USN:", "USN: uuid:synthetic-device-1::upnp:rootdevice");
    assert_eq!(findings(&nonstandard, &p).0, [FindingKind::UsnUuidNonStandard]);
}

#[test]
fn duplicate_headers_are_reported() {
    let dup = ALIVE.replace(
        "CACHE-CONTROL: max-age=1800\r\n",
        "CACHE-CONTROL: max-age=1800\r\nCache-Control: max-age=60\r\n",
    );
    let (f, r) = findings(&dup, &SsdpPolicy::new());
    assert_eq!(f, [FindingKind::DuplicateHeader(KnownHeader::CacheControl)]);
    assert_eq!(r.findings, 1);
}

#[test]
fn start_line_findings() {
    let p = SsdpPolicy::new();
    let target = ALIVE.replacen("NOTIFY * HTTP/1.1", "NOTIFY /x HTTP/1.1", 1);
    assert_eq!(findings(&target, &p).0, [FindingKind::RequestTargetNotAsterisk]);
    let version = ALIVE.replacen("NOTIFY * HTTP/1.1", "NOTIFY * HTTP/1.0", 1);
    assert_eq!(findings(&version, &p).0, [FindingKind::VersionNotHttp11]);
    let status = RESPONSE.replacen("HTTP/1.1 200 OK", "HTTP/1.1 500 Error", 1);
    assert_eq!(findings(&status, &p).0, [FindingKind::ResponseStatusNot200(500)]);
    let method = "SUBSCRIBE * HTTP/1.1\r\n\r\n";
    assert_eq!(findings(method, &p).0, [FindingKind::NonStandardMethod]);
}

#[test]
fn unknown_nts_and_non_multicast_host() {
    let p = SsdpPolicy::new();
    let nts = edit(BYEBYE, "NTS:", "NTS: ssdp:propchange");
    assert_eq!(findings(&nts, &p).0, [FindingKind::UnknownNts]);
    let host = edit(BYEBYE, "HOST:", "HOST: 192.168.1.20:1900");
    assert_eq!(findings(&host, &p).0, [FindingKind::HostNotMulticast]);
}

#[test]
fn inventory_alive_refresh_and_byebye() {
    let mut inv: DeviceInventory<4> = DeviceInventory::new();
    assert_eq!(inv.observe(&parse(ALIVE), 1_000), ObserveOutcome::Inserted);
    let usn = b"uuid:00000000-0000-4000-8000-000000000001::upnp:rootdevice";
    let d = inv.get(usn).expect("stored");
    assert_eq!(d.expires_ms(), 1_000 + 1_800_000);
    assert_eq!(d.boot_id(), Some(1));
    assert_eq!(d.config_id(), Some(7));
    assert_eq!(d.location().as_bytes(), b"http://192.168.1.20:8080/desc.xml");
    assert_eq!(d.device_type().as_bytes(), b"upnp:rootdevice");

    assert_eq!(
        inv.observe(&parse(ALIVE), 2_000),
        ObserveOutcome::Refreshed { boot_id_changed: false }
    );
    let rebooted = edit(ALIVE, "BOOTID", "BOOTID.UPNP.ORG: 2");
    assert_eq!(
        inv.observe(&parse(&rebooted), 3_000),
        ObserveOutcome::Refreshed { boot_id_changed: true }
    );
    assert_eq!(inv.observe(&parse(BYEBYE), 4_000), ObserveOutcome::Removed);
    assert!(inv.is_empty());
    assert_eq!(inv.observe(&parse(BYEBYE), 5_000), ObserveOutcome::Ignored);
}

#[test]
fn inventory_response_and_ignored_kinds() {
    let mut inv: DeviceInventory<2> = DeviceInventory::new();
    assert_eq!(inv.observe(&parse(RESPONSE), 0), ObserveOutcome::Inserted);
    assert_eq!(inv.observe(&parse(MSEARCH), 0), ObserveOutcome::Ignored);
    let d = inv.iter().next().unwrap();
    assert_eq!(d.device_type().as_bytes(), b"urn:schemas-upnp-org:device:Basic:1");
}

#[test]
fn inventory_expiry_and_capacity() {
    let mut inv: DeviceInventory<1> = DeviceInventory::new();
    assert_eq!(inv.observe(&parse(ALIVE), 0), ObserveOutcome::Inserted);
    assert_eq!(inv.observe(&parse(RESPONSE), 10), ObserveOutcome::TableFull);
    assert_eq!(inv.expire(1_799_999), 0);
    // A full table reclaims expired entries before refusing.
    assert_eq!(inv.observe(&parse(RESPONSE), 1_800_000), ObserveOutcome::Inserted);
    assert_eq!(inv.len(), 1);
}

#[test]
fn inventory_rejects_missing_usn_and_bad_max_age() {
    let mut inv: DeviceInventory<1> = DeviceInventory::new();
    assert_eq!(inv.observe(&parse(&edit(ALIVE, "USN:", "")), 0), ObserveOutcome::MissingUsn);
    assert_eq!(
        inv.observe(&parse(&edit(ALIVE, "CACHE-CONTROL:", "CACHE-CONTROL: no-store")), 0),
        ObserveOutcome::InvalidMaxAge
    );
    let long_usn = format!("USN: uuid:{}", "a".repeat(124)); // 5 + 124 = 129 > 128
    assert_eq!(
        inv.observe(&parse(&edit(ALIVE, "USN:", &long_usn)), 0),
        ObserveOutcome::UsnTooLong
    );
    assert!(inv.is_empty());
}

#[test]
fn inventory_update_changes_boot_id_without_expiry_change() {
    let mut inv: DeviceInventory<1> = DeviceInventory::new();
    inv.observe(&parse(ALIVE), 0);
    let update = "NOTIFY * HTTP/1.1\r\n\
HOST: 239.255.255.250:1900\r\n\
LOCATION: http://192.168.1.21/desc.xml\r\n\
NT: upnp:rootdevice\r\n\
NTS: ssdp:update\r\n\
USN: uuid:00000000-0000-4000-8000-000000000001::upnp:rootdevice\r\n\
BOOTID.UPNP.ORG: 1\r\n\
CONFIGID.UPNP.ORG: 7\r\n\
NEXTBOOTID.UPNP.ORG: 2\r\n\
\r\n";
    assert!(findings(update, &SsdpPolicy::new()).0.is_empty());
    assert_eq!(
        inv.observe(&parse(update), 500),
        ObserveOutcome::Refreshed { boot_id_changed: true }
    );
    let d = inv.iter().next().unwrap();
    assert_eq!(d.boot_id(), Some(2));
    assert_eq!(d.location().as_bytes(), b"http://192.168.1.21/desc.xml");
    assert_eq!(d.expires_ms(), 1_800_000);
}

#[test]
fn parse_errors_are_typed() {
    let l = ParseLimits::new();
    assert_eq!(SsdpMessage::<'_, 4>::parse(b"", &l).unwrap_err(), Error::Empty);
    let long = vec![b'A'; 5000];
    assert_eq!(SsdpMessage::<'_, 4>::parse(&long, &l).unwrap_err(), Error::MessageTooLong);
}

#[test]
fn debug_output_is_redacted() {
    let mut inv: DeviceInventory<1> = DeviceInventory::new();
    inv.observe(&parse(ALIVE), 0);
    let s = format!("{:?} {:?}", inv.iter().next().unwrap(), parse(ALIVE));
    assert!(!s.contains("00000000-0000"));
    assert!(!s.contains("192.168"));
}

proptest! {
    #[test]
    fn parse_validate_observe_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..800)) {
        if let Ok(msg) = SsdpMessage::<'_, 16>::parse(&bytes, &ParseLimits::new()) {
            prop_assert!(msg.headers().len() <= 16);
            let _ = validate(&msg, &SsdpPolicy::new(), |_| {});
            let mut inv: DeviceInventory<2> = DeviceInventory::new();
            let _ = inv.observe(&msg, 0);
            prop_assert!(inv.len() <= 2);
        }
    }

    #[test]
    fn mutated_fixture_never_panics(pos in 0usize..400, val in any::<u8>()) {
        let mut bytes = ALIVE.as_bytes().to_vec();
        if let Some(b) = bytes.get_mut(pos) {
            *b = val;
        }
        if let Ok(msg) = SsdpMessage::<'_, 16>::parse(&bytes, &ParseLimits::new()) {
            let _ = validate(&msg, &SsdpPolicy::new(), |_| {});
            let mut inv: DeviceInventory<1> = DeviceInventory::new();
            let _ = inv.observe(&msg, u64::MAX);
        }
    }
}
