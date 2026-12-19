//! Builds a synthetic partition table with a deliberate mistake and prints findings.
//!
//! Host example (uses `std`); the library itself is `no_std`. Not executed in the
//! authoring phase.

use embedded_sec_partition_inspect::{inspect, parse_table, FindingList, InspectPolicy};

fn entry(ptype: u8, subtype: u8, offset: u32, size: u32, label: &[u8]) -> [u8; 32] {
    let mut r = [0u8; 32];
    r[0] = 0xAA;
    r[1] = 0x50;
    r[2] = ptype;
    r[3] = subtype;
    r[4..8].copy_from_slice(&offset.to_le_bytes());
    r[8..12].copy_from_slice(&size.to_le_bytes());
    let n = label.len().min(16);
    r[12..12 + n].copy_from_slice(&label[..n]);
    r
}

fn main() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&entry(0x01, 0x02, 0x9000, 0x6000, b"nvs"));
    bytes.extend_from_slice(&entry(0x01, 0x01, 0xF000, 0x1000, b"phy_init"));
    // Deliberate mistake: OTA app without an otadata partition.
    bytes.extend_from_slice(&entry(0x00, 0x10, 0x10000, 0x10_0000, b"ota_0"));
    bytes.resize(0xC00, 0xFF);

    let table = match parse_table(&bytes) {
        Ok(t) => t,
        Err(e) => {
            println!("structural error: {e}");
            return;
        }
    };
    for e in table.entries() {
        println!(
            "slot {} {:?} {} {:?} 0x{:x}+0x{:x}",
            e.slot,
            e.label,
            e.ptype,
            e.subtype,
            e.offset,
            e.size
        );
    }
    let policy = InspectPolicy::new().with_flash_size(4 * 1024 * 1024);
    let mut findings = FindingList::<16>::new();
    inspect(&table, &policy, table.unchecked_md5_status(), |f| {
        findings.push(f);
    });
    for f in findings.iter() {
        println!("[{:?}] {f}", f.severity());
    }
}
