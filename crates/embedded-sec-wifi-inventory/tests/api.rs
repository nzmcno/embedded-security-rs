//! Integration tests through the public API. All identifiers are synthetic
//! locally administered addresses (02:00:00:xx:xx:xx) and synthetic SSIDs.

use embedded_sec_wifi_inventory::{
    ApObservation, Bssid, BssidMask, Error, EvictionPolicy, ExportPolicy, Inventory,
    ObserveOutcome, Ssid, SsidExport, SSID_MAX_LEN,
};

fn bssid(n: u8) -> Bssid {
    Bssid::new([0x02, 0x00, 0x00, 0x00, 0x00, n])
}

fn sighting(n: u8, ssid: &[u8], t: u64) -> ApObservation {
    ApObservation::new(bssid(n), Ssid::new(ssid).expect("short ssid"), 6, -60, t)
}

#[test]
fn ssid_limits() {
    assert_eq!(SSID_MAX_LEN, 32);
    assert!(Ssid::new(&[b'a'; 32]).is_ok());
    assert_eq!(Ssid::new(&[b'a'; 33]), Err(Error::SsidTooLong { len: 33 }));
}

#[test]
fn survey_lifecycle() {
    let mut inv: Inventory<4> = Inventory::new(EvictionPolicy::EvictLeastRecentlySeen);
    assert_eq!(inv.capacity(), 4);
    assert_eq!(
        inv.eviction_policy(),
        EvictionPolicy::EvictLeastRecentlySeen
    );

    for (n, t) in [(3u8, 0u64), (1, 10), (4, 20), (2, 30)] {
        assert_eq!(
            inv.observe(&sighting(n, b"lab-ap", t)),
            Ok(ObserveOutcome::Inserted)
        );
    }
    // Hidden network sighting of an existing BSSID.
    assert_eq!(
        inv.observe(&sighting(1, &[], 40)),
        Ok(ObserveOutcome::Updated)
    );
    assert!(inv.get(&bssid(1)).expect("present").is_hidden());

    // Full: oldest last_seen is BSSID 3 (t = 0).
    assert_eq!(
        inv.observe(&sighting(9, b"lab-ap-9", 50)),
        Ok(ObserveOutcome::Evicted(bssid(3)))
    );
    let order: Vec<u8> = inv.iter().map(|e| e.bssid().octets()[5]).collect();
    assert_eq!(order, [1, 2, 4, 9]);

    // Expire anything not seen in the last 25 ms at t = 60:
    // 1 (40, age 20) kept, 2 (30, age 30) removed, 4 (20, age 40) removed,
    // 9 (50, age 10) kept.
    assert_eq!(inv.expire(60, 25), 2);
    let order: Vec<u8> = inv.iter().map(|e| e.bssid().octets()[5]).collect();
    assert_eq!(order, [1, 9]);
    assert_eq!(inv.count_locally_administered(), 2);
}

#[test]
fn default_export_is_privacy_preserving() {
    let mut inv: Inventory<2> = Inventory::default();
    let obs = ApObservation::new(
        Bssid::new([0x02, 0x00, 0x00, 0xab, 0xcd, 0xef]),
        Ssid::new(b"lab-ap-1").expect("ssid"),
        11,
        -71,
        5,
    )
    .with_security_flags(0x03);
    inv.observe(&obs).expect("room");
    let exported: Vec<_> = inv.export_iter(ExportPolicy::default()).collect();
    assert_eq!(exported.len(), 1);
    let ap = exported[0];
    assert_eq!(
        ap.bssid.map(|b| b.to_string()),
        Some("02:00:00:00:00:00".to_string())
    );
    assert!(ap.locally_administered);
    assert_eq!(ap.ssid, None);
    assert_eq!(ap.ssid_len, Some(8));
    assert!(!ap.ssid_hidden);
    assert_eq!(ap.channel, 11);
    assert_eq!(ap.last_rssi_dbm, -71);
    assert_eq!(ap.security_flags, 0x03);
    assert_eq!(ap.seen_count, 1);
    // Debug output of the export does not contain SSID text or low octets.
    let debug = format!("{ap:?}");
    assert!(!debug.contains("lab-ap"));
    assert!(!debug.contains("ab:cd:ef"));
}

#[test]
fn explicit_full_and_omit_exports() {
    let mut inv: Inventory<1> = Inventory::default();
    inv.observe(&sighting(7, b"lab-ap-7", 0)).expect("room");
    let full = ExportPolicy::new(BssidMask::Full, SsidExport::Full).expect("valid");
    let ap = inv.export_iter(full).next().expect("one entry");
    assert_eq!(ap.bssid.map(|b| b.octets()), Some(bssid(7).octets()));
    assert_eq!(
        ap.ssid.map(|s| s.as_bytes().to_vec()),
        Some(b"lab-ap-7".to_vec())
    );

    let omit = ExportPolicy::new(BssidMask::Omit, SsidExport::Omit).expect("valid");
    let ap = inv.export_iter(omit).next().expect("one entry");
    assert_eq!(ap.bssid, None);
    assert_eq!(ap.ssid, None);
    assert_eq!(ap.ssid_len, None);

    assert_eq!(
        ExportPolicy::new(BssidMask::ZeroLowerBits(49), SsidExport::Full),
        Err(Error::InvalidMaskBits(49))
    );
}

#[test]
fn debug_of_inventory_redacts_identifiers() {
    let mut inv: Inventory<1> = Inventory::default();
    let obs = ApObservation::new(
        Bssid::new([0x02, 0x00, 0x00, 0x12, 0x34, 0x56]),
        Ssid::new(b"lab-secret-name").expect("ssid"),
        1,
        -50,
        0,
    );
    inv.observe(&obs).expect("room");
    let debug = format!("{inv:?}");
    assert!(!debug.contains("lab-secret-name"));
    assert!(!debug.contains("12:34:56"));
    assert!(debug.contains("02:00:00:**:**:**"));
}

#[test]
fn bssid_slice_and_bits() {
    assert_eq!(
        Bssid::from_slice(&[1, 2, 3]),
        Err(Error::InvalidBssidLength { len: 3 })
    );
    let b = Bssid::from_slice(&[0x02, 0, 0, 0, 0, 1]).expect("six octets");
    assert!(b.is_locally_administered());
    assert!(!b.is_group());
}

#[test]
fn error_traits() {
    fn assert_error<E: core::error::Error + Copy + Eq + core::hash::Hash>(_: E) {}
    assert_error(Error::InventoryFull);
    assert_eq!(Error::InventoryFull.to_string(), "inventory full");
}
