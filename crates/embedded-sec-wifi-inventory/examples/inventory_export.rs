//! Host-side example: build an inventory from synthetic sightings, expire
//! stale entries and print a privacy-filtered export.
//!
//! All BSSIDs are synthetic locally administered addresses and all SSIDs are
//! synthetic. Not executed in the authoring phase.

use embedded_sec_wifi_inventory::{
    ApObservation, Bssid, Error, EvictionPolicy, ExportPolicy, Inventory, Ssid,
};

fn main() -> Result<(), Error> {
    let mut inventory: Inventory<8> = Inventory::new(EvictionPolicy::EvictLeastRecentlySeen);

    // (last BSSID octet, SSID, channel, RSSI dBm, timestamp ms)
    let sightings: [(u8, &[u8], u8, i8, u64); 5] = [
        (0x01, b"lab-ap-1", 1, -48, 0),
        (0x02, b"", 6, -71, 500),
        (0x01, b"lab-ap-1", 1, -50, 1_000),
        (0x03, b"lab-guest", 11, -83, 1_200),
        (0x04, b"lab-old", 6, -90, 10),
    ];
    for (last, ssid, channel, rssi, t) in sightings {
        let bssid = Bssid::new([0x02, 0x00, 0x00, 0x00, 0x00, last]);
        let obs = ApObservation::new(bssid, Ssid::new(ssid)?, channel, rssi, t);
        inventory.observe(&obs)?;
    }

    // Drop anything not seen during the last second (at t = 1 500 ms).
    let removed = inventory.expire(1_500, 1_000);
    println!("expired {removed} entries, {} remain", inventory.len());
    println!(
        "{} entries use locally administered BSSIDs",
        inventory.count_locally_administered()
    );

    for ap in inventory.export_iter(ExportPolicy::minimal()) {
        let bssid = ap.bssid.map(|b| b.to_string()).unwrap_or_default();
        println!(
            "bssid={bssid} ssid_len={:?} hidden={} ch={} rssi={} seen={}",
            ap.ssid_len, ap.ssid_hidden, ap.channel, ap.last_rssi_dbm, ap.seen_count
        );
    }
    Ok(())
}
