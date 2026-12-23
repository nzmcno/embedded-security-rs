//! Synthetic walk-through: a separated DULT accessory, a near-owner DULT
//! accessory and a Tile (whose format indicates no state) are seen while the
//! user moves through four coarse location buckets. Under the default policy
//! the separated accessory and the Tile raise "travelling with you"; the
//! near-owner accessory never does. With `StateFilter::SEPARATED_ONLY` the
//! Tile would be ignored as well.
//!
//! All bytes are synthetic; nothing here touches a radio.

use embedded_sec_ble_tracker_detect::{
    classify, CorrelationKey, FollowDetector, FollowPolicy, LocationBucket, SessionSalt, Sighting,
};

fn main() {
    // In firmware, draw the salt from the hardware RNG at session start.
    let salt = SessionSalt::new([0x5A; 16]);
    let mut detector = FollowDetector::<32>::new(FollowPolicy::balanced()).expect("valid policy");

    // DULT accessory, separated (near-owner bit 0), 8-octet synthetic payload.
    let dult = [0x0D, 0x16, 0xB2, 0xFC, 0x01, 0x00, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA];
    let dult_addr = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    // DULT accessory near its owner (near-owner bit 1). A real one would also
    // rotate address and payload every 15 minutes in this state.
    let near = [0x0D, 0x16, 0xB2, 0xFC, 0x02, 0x01, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB];
    let near_addr = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
    // Tile: no documented state, correlated by its static address.
    let tile = [0x07, 0x16, 0xED, 0xFE, 0x02, 0x00, 0xCC, 0xCC];
    let tile_addr = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];

    let seen = [
        (&dult[..], &dult_addr),
        (&near[..], &near_addr),
        (&tile[..], &tile_addr),
    ];
    // (minutes since start, caller-assigned coarse bucket)
    let walk = [(0u64, 1u32), (25, 2), (45, 3), (60, 4)];
    for (minutes, bucket) in walk {
        for (adv, addr) in seen {
            let Some(candidate) = classify(adv) else { continue };
            let key = CorrelationKey::derive(&salt, &candidate, addr);
            let sighting =
                Sighting::from_candidate(minutes * 60, LocationBucket(bucket), key, &candidate);
            let outcome = detector.observe(&sighting).expect("monotonic time");
            for finding in [outcome.info, outcome.following].into_iter().flatten() {
                println!(
                    "t={:>4} min  {:?}  {}  ({} via {}, {} buckets, {} s)",
                    minutes,
                    finding.severity,
                    finding.kind,
                    finding.state,
                    finding.format,
                    finding.distinct_buckets,
                    finding.span_s,
                );
            }
        }
    }
    println!("tracked identities: {}", detector.len());
}
