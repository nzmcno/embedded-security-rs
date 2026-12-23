//! Builds a synthetic OTA data partition (update started once, never confirmed) and prints
//! the assessment.
//!
//! Usage (later validation phase): `cargo run --example inspect_otadata`.
//! To inspect a real dump you are authorized to examine, replace `synthetic_partition()`
//! with the bytes of the `data/ota` partition.

use embedded_sec_otadata_inspect::{
    assess_with_layout, ota_select_crc, parse_otadata, AppLayout, AppPartition, RollbackConfig,
    ENTRY_SIZE, OTADATA_MIN_LEN, SECTOR_SIZE, STATE_PENDING_VERIFY, STATE_VALID,
};

fn put_entry(partition: &mut [u8], offset: usize, sequence: u32, state: u32) {
    let entry = &mut partition[offset..offset + ENTRY_SIZE];
    entry[0..4].copy_from_slice(&sequence.to_le_bytes());
    entry[24..28].copy_from_slice(&state.to_le_bytes());
    entry[28..32].copy_from_slice(&ota_select_crc(sequence).to_le_bytes());
}

fn synthetic_partition() -> Vec<u8> {
    let mut partition = vec![0xFF; OTADATA_MIN_LEN];
    put_entry(&mut partition, 0, 1, STATE_VALID);
    put_entry(&mut partition, SECTOR_SIZE, 2, STATE_PENDING_VERIFY);
    partition
}

fn main() {
    let bytes = synthetic_partition();
    let data = match parse_otadata(&bytes) {
        Ok(data) => data,
        Err(error) => {
            eprintln!("not an OTA data partition: {error}");
            return;
        }
    };
    for (index, entry) in data.entries() {
        println!(
            "{index}: sequence {} state {} {:?}",
            entry.sequence(),
            entry.state(),
            entry.condition()
        );
    }

    let apps = [
        AppPartition::new("factory", 0x00),
        AppPartition::new("ota_0", 0x10),
        AppPartition::new("ota_1", 0x11),
    ];
    let layout = AppLayout::from_partitions(&apps);
    let report = assess_with_layout(&data, &layout, RollbackConfig::Enabled);
    println!("posture: {:?}", report.posture);
    println!("next boot: {:?}", report.prediction.target);
    if let Some(partition) = layout.partition_for_target(&report.prediction.target) {
        println!("partition: {}", partition.label);
    }
    for finding in report.findings.iter() {
        println!("[{:?}] {finding}", finding.severity());
    }
}
