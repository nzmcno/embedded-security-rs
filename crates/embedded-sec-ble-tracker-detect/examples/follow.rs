//! Synthetic walk-through: a separated DULT accessory and a near-owner FMDN
//! tag are seen while the user moves through four coarse location buckets.
//! Only the separated, unknown tracker raises "travelling with you".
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
    // Google FMDN normal frame (0x40) with a synthetic 20-octet EID.
    let mut fmdn = vec![0x18, 0x16, 0xAA, 0xFE, 0x40];
    fmdn.extend_from_slice(&[0xBB; 20]);
    let fmdn_addr = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];

    // (minutes since start, caller-assigned coarse bucket)
    let walk = [(0u64, 1u32), (25, 2), (45, 3), (60, 4)];
    for (minutes, bucket) in walk {
        for (adv, addr) in [(&dult[..], &dult_addr), (&fmdn[..], &fmdn_addr)] {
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
