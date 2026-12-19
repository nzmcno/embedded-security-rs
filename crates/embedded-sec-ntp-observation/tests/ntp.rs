//! Integration tests through the public API with synthetic packets.

use embedded_sec_ntp_observation::{
    assess, Exchange, FindingKind, KissCode, Mode, NtpMessage, NtpPolicy, Report, Severity,
    SignedFixed, Timestamp,
};
use proptest::prelude::*;

/// T1 used by the synthetic client: NTP era-0 second 0xE7B00000, fraction 0.
const T1: u64 = 0xE7B0_0000_0000_0000;
const ONE_S: u64 = 1 << 32;
const HALF_S: u64 = 1 << 31;

/// Builds a 48-octet packet:
///
/// ```text
/// 0      LI(2) VN(3) Mode(3)      = first
/// 1      stratum
/// 2      poll 6
/// 3      precision -20 (0xEC)
/// 4..8   root delay      (16.16)
/// 8..12  root dispersion (16.16)
/// 12..16 reference id
/// 16..24 reference timestamp = origin (arbitrary)
/// 24..32 origin timestamp
/// 32..40 receive timestamp
/// 40..48 transmit timestamp
/// ```
#[allow(clippy::too_many_arguments)]
fn packet(
    first: u8,
    stratum: u8,
    root_delay: u32,
    root_dispersion: u32,
    refid: [u8; 4],
    origin: u64,
    receive: u64,
    transmit: u64,
) -> Vec<u8> {
    let mut v = vec![first, stratum, 6, 0xEC];
    v.extend_from_slice(&root_delay.to_be_bytes());
    v.extend_from_slice(&root_dispersion.to_be_bytes());
    v.extend_from_slice(&refid);
    v.extend_from_slice(&origin.to_be_bytes());
    v.extend_from_slice(&origin.to_be_bytes());
    v.extend_from_slice(&receive.to_be_bytes());
    v.extend_from_slice(&transmit.to_be_bytes());
    assert_eq!(v.len(), 48);
    v
}

/// LI=0 VN=4 Mode=4: 0b00_100_100 = 0x24.
const V4_SERVER: u8 = 0x24;
/// LI=3 VN=4 Mode=4: 0b11_100_100 = 0xE4.
const V4_SERVER_UNSYNC: u8 = 0xE4;
/// Reference id 192.0.2.1 (RFC 5737 documentation address).
const REFID: [u8; 4] = [192, 0, 2, 1];

/// Server answer: T2 = T1 + 1.0 s, T3 = T2 + 0.5 s.
fn good_response() -> Vec<u8> {
    packet(V4_SERVER, 2, 0x10, 0x20, REFID, T1, T1 + ONE_S, T1 + ONE_S + HALF_S)
}

/// Client receives at T4 = T1 + 2.0 s.
fn exchange() -> Exchange {
    Exchange::new(Timestamp(T1), Timestamp(T1 + 2 * ONE_S))
}

fn run(bytes: &[u8], ex: Option<&Exchange>, policy: &NtpPolicy) -> (Vec<FindingKind>, Report) {
    let msg = NtpMessage::parse(bytes).expect("synthetic packet parses");
    let mut v = Vec::new();
    let r = assess(&msg, ex, policy, |f| v.push(f.kind));
    (v, r)
}

#[test]
fn good_exchange_yields_measurement_without_findings() {
    let (f, r) = run(&good_response(), Some(&exchange()), &NtpPolicy::new());
    assert!(f.is_empty(), "{f:?}");
    let m = r.measurement.expect("measurement");
    // Hand derivation in src/time.rs: offset 0.25 s, delay 1.5 s.
    assert_eq!(m.offset, SignedFixed(0x4000_0000));
    assert_eq!(m.delay, SignedFixed(0x1_8000_0000));
    assert_eq!(r.highest, None);
}

#[test]
fn offset_threshold_is_exclusive() {
    let at = NtpPolicy::new().with_max_abs_offset_ms(250);
    assert!(run(&good_response(), Some(&exchange()), &at).0.is_empty());
    let below = NtpPolicy::new().with_max_abs_offset_ms(249);
    let (f, r) = run(&good_response(), Some(&exchange()), &below);
    assert_eq!(f, [FindingKind::OffsetBeyondThreshold { offset_ms: 250 }]);
    assert_eq!(r.highest, Some(Severity::Medium));
}

#[test]
fn origin_mismatch_is_bogus_and_skips_measurement() {
    let ex = Exchange::new(Timestamp(T1 + 1), Timestamp(T1 + 2 * ONE_S));
    let (f, r) = run(&good_response(), Some(&ex), &NtpPolicy::new());
    assert_eq!(f, [FindingKind::OriginMismatch]);
    assert!(r.measurement.is_none());
    assert_eq!(r.highest, Some(Severity::High));
}

#[test]
fn kiss_of_death_rate() {
    let kod = packet(V4_SERVER_UNSYNC, 0, 0, 0, *b"RATE", T1, 0, 0);
    let (f, r) = run(&kod, Some(&exchange()), &NtpPolicy::new());
    assert_eq!(f, [FindingKind::KissOfDeath(KissCode::Rate)]);
    assert!(r.measurement.is_none());
    let ex = Exchange::new(Timestamp(T1 + ONE_S), Timestamp(T1 + 2 * ONE_S));
    let (f, _) = run(&kod, Some(&ex), &NtpPolicy::new());
    assert_eq!(
        f,
        [FindingKind::KissOfDeath(KissCode::Rate), FindingKind::OriginMismatch],
        "spoofed KoD is detectable by origin"
    );
}

#[test]
fn stratum_checks() {
    let zero = packet(V4_SERVER, 0, 0, 0, [0, 0, 0, 0], T1, T1 + ONE_S, T1 + ONE_S);
    assert_eq!(run(&zero, None, &NtpPolicy::new()).0, [FindingKind::InvalidStratum]);
    let unsync = packet(V4_SERVER_UNSYNC, 16, 0, 0, REFID, T1, T1 + ONE_S, T1 + ONE_S);
    assert_eq!(
        run(&unsync, None, &NtpPolicy::new()).0,
        [FindingKind::UnsynchronizedStratum, FindingKind::LeapUnsynchronized]
    );
    let reserved = packet(V4_SERVER, 200, 0, 0, REFID, T1, T1 + ONE_S, T1 + ONE_S);
    assert_eq!(run(&reserved, None, &NtpPolicy::new()).0, [FindingKind::ReservedStratum(200)]);
    for ok in [1u8, 15] {
        let p = packet(V4_SERVER, ok, 0, 0, REFID, T1, T1 + ONE_S, T1 + ONE_S);
        assert!(run(&p, None, &NtpPolicy::new()).0.is_empty(), "stratum {ok}");
    }
}

#[test]
fn leap_unsynchronized_in_server_response() {
    let p = packet(V4_SERVER_UNSYNC, 2, 0, 0, REFID, T1, T1 + ONE_S, T1 + ONE_S);
    assert_eq!(run(&p, None, &NtpPolicy::new()).0, [FindingKind::LeapUnsynchronized]);
}

#[test]
fn zero_timestamps() {
    let p = packet(V4_SERVER, 2, 0, 0, REFID, T1, T1 + ONE_S, 0);
    let (f, r) = run(&p, Some(&exchange()), &NtpPolicy::new());
    assert_eq!(f, [FindingKind::ZeroTransmitTimestamp]);
    assert!(r.measurement.is_none());
    let p = packet(V4_SERVER, 2, 0, 0, REFID, T1, 0, T1 + ONE_S);
    assert_eq!(run(&p, None, &NtpPolicy::new()).0, [FindingKind::ZeroReceiveTimestamp]);
}

#[test]
fn client_request_is_not_judged_as_server() {
    // LI=0 VN=4 Mode=3: 0b00_100_011 = 0x23; clients send stratum 0.
    let p = packet(0x23, 0, 0, 0, [0; 4], 0, 0, T1);
    assert!(run(&p, None, &NtpPolicy::new()).0.is_empty());
    let (f, _) = run(&p, Some(&exchange()), &NtpPolicy::new());
    assert_eq!(f, [FindingKind::UnexpectedMode(Mode::Client), FindingKind::OriginMismatch]);
}

#[test]
fn version_and_reserved_mode() {
    // LI=0 VN=2 Mode=4: 0b00_010_100 = 0x14.
    let v2 = packet(0x14, 2, 0, 0, REFID, T1, T1 + ONE_S, T1 + ONE_S);
    assert_eq!(run(&v2, None, &NtpPolicy::new()).0, [FindingKind::UnsupportedVersion(2)]);
    // LI=0 VN=3 Mode=4: 0b00_011_100 = 0x1C.
    let v3 = packet(0x1C, 2, 0, 0, REFID, T1, T1 + ONE_S, T1 + ONE_S);
    assert!(run(&v3, None, &NtpPolicy::new()).0.is_empty());
    // LI=0 VN=4 Mode=0: 0x20.
    let m0 = packet(0x20, 2, 0, 0, REFID, T1, T1 + ONE_S, T1 + ONE_S);
    assert_eq!(run(&m0, None, &NtpPolicy::new()).0, [FindingKind::ReservedMode]);
}

#[test]
fn root_distance_threshold() {
    // root delay 2.0 s (0x0002_0000): distance = 2.0 / 2 + 0 = 1000 ms, not above 1000.
    let at = packet(V4_SERVER, 2, 0x0002_0000, 0, REFID, T1, T1 + ONE_S, T1 + ONE_S);
    assert!(run(&at, None, &NtpPolicy::new()).0.is_empty());
    // + dispersion 66/65536 s = 1007 us (floor) => 1 001 007 us => 1001 ms.
    let above = packet(V4_SERVER, 2, 0x0002_0000, 66, REFID, T1, T1 + ONE_S, T1 + ONE_S);
    assert_eq!(
        run(&above, None, &NtpPolicy::new()).0,
        [FindingKind::RootDistanceExceeded { root_distance_ms: 1001 }]
    );
}

#[test]
fn negative_delay_is_reported() {
    // T2 = T1, T3 = T1 + 1.5 s, T4 = T1 + 1.0 s:
    // delay = (T4-T1) - (T3-T2) = 1.0 - 1.5 = -0.5 s; offset = (0 + 0.5) / 2 = 0.25 s.
    let p = packet(V4_SERVER, 2, 0, 0, REFID, T1, T1, T1 + ONE_S + HALF_S);
    let ex = Exchange::new(Timestamp(T1), Timestamp(T1 + ONE_S));
    let (f, r) = run(&p, Some(&ex), &NtpPolicy::new());
    assert_eq!(f, [FindingKind::NegativeDelay]);
    let m = r.measurement.unwrap();
    assert_eq!(m.delay, SignedFixed(-0x8000_0000));
    assert_eq!(m.offset, SignedFixed(0x4000_0000));
}

#[test]
fn exchange_across_era_rollover() {
    let t1: u64 = 0xFFFF_FFFF_8000_0000;
    let p = packet(
        V4_SERVER,
        2,
        0,
        0,
        REFID,
        t1,
        t1.wrapping_add(ONE_S),
        t1.wrapping_add(ONE_S + HALF_S),
    );
    let ex = Exchange::new(Timestamp(t1), Timestamp(t1.wrapping_add(2 * ONE_S)));
    let (f, r) = run(&p, Some(&ex), &NtpPolicy::new());
    assert!(f.is_empty(), "{f:?}");
    assert_eq!(r.measurement.unwrap().offset.to_millis(), 250);
}

#[test]
fn malformed_trailer_is_reported() {
    let mut p = good_response();
    p.extend_from_slice(&[0; 7]);
    assert_eq!(run(&p, None, &NtpPolicy::new()).0, [FindingKind::MalformedTrailer]);
}

#[test]
fn mode7_monlist_and_mode6_write_are_flagged() {
    // 17 00 03 2A: mode 7 request, implementation 3, request code 42.
    let monlist = [0x17u8, 0x00, 0x03, 0x2A, 0x00, 0x00, 0x00, 0x00];
    let (f, r) = run(&monlist, None, &NtpPolicy::new());
    assert_eq!(
        f,
        [
            FindingKind::PrivateMessage { request_code: 42, response: false },
            FindingKind::Monlist { response: false }
        ]
    );
    assert_eq!(r.highest, Some(Severity::Medium));
    // Response bit set (0x97): a host that answers monlist.
    let answer = [0x97u8, 0x00, 0x03, 0x2A, 0x00, 0x00, 0x00, 0x00];
    assert_eq!(run(&answer, None, &NtpPolicy::new()).1.highest, Some(Severity::High));

    // 16 03: mode 6 request, opcode 3 (write variables).
    let write = [0x16u8, 0x03, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    let (f, _) = run(&write, Some(&exchange()), &NtpPolicy::new());
    assert_eq!(
        f,
        [
            FindingKind::ControlMessage { opcode: 3, response: false },
            FindingKind::ControlWriteRequest { opcode: 3 },
            FindingKind::UnexpectedMode(Mode::Control)
        ]
    );
}

proptest! {
    #[test]
    fn parse_and_assess_never_panic(
        bytes in proptest::collection::vec(any::<u8>(), 0..160),
        t1 in any::<u64>(),
        t4 in any::<u64>(),
        threshold in any::<u64>(),
    ) {
        if let Ok(msg) = NtpMessage::parse(&bytes) {
            let ex = Exchange::new(Timestamp(t1), Timestamp(t4));
            let policy = NtpPolicy::new().with_max_abs_offset_ms(threshold);
            let r = assess(&msg, Some(&ex), &policy, |_| {});
            if let Some(m) = r.measurement {
                let _ = (m.offset.to_nanos(), m.delay.to_millis(), m.offset.abs_millis());
            }
            let _ = assess(&msg, None, &policy, |_| {});
            if let NtpMessage::Time(t) = msg {
                let s = t.trailer_summary();
                prop_assert!(usize::from(s.extension_fields) <= embedded_sec_ntp_observation::MAX_EXTENSION_FIELDS);
                prop_assert!(t.extension_fields().count() <= embedded_sec_ntp_observation::MAX_EXTENSION_FIELDS);
            }
        }
    }

    #[test]
    fn delay_matches_rfc5905_definition(a in any::<u64>(), b in any::<u64>(), c in any::<u64>(), d in any::<u64>()) {
        let m = embedded_sec_ntp_observation::compute_measurement(Timestamp(a), Timestamp(b), Timestamp(c), Timestamp(d));
        let _ = (m.offset.to_millis(), m.delay.to_nanos());
        prop_assert!(m.delay_saturated || i128::from(m.delay.0) == i128::from(Timestamp(d).wrapping_diff(Timestamp(a)).0) - i128::from(Timestamp(c).wrapping_diff(Timestamp(b)).0));
    }
}
