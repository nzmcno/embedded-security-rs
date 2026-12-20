//! Builds a small synthetic NVS partition in memory, then prints a per-namespace
//! summary and the findings with key names redacted to their length.
//!
//! Usage (later validation phase): `cargo run --example inspect_nvs`.
//! To inspect a real dump you are authorized to examine, replace `synthetic_partition()`
//! with the file's bytes.

use embedded_sec_nvs_inspect::{
    assess, crc32_le, nvs_crc32, parse_partition, summarize, AuditPolicy, FindingList, ItemRef,
    KeyRedaction, NVS_CRC_SEED, PAGE_SIZE,
};

/// Writes one 32-byte entry (header CRC computed) at `index` and marks it written.
fn put_entry(page: &mut [u8], index: usize, head: [u8; 4], key: &str, data: [u8; 8]) {
    let mut e = [0u8; 32];
    e[0..4].copy_from_slice(&head);
    e[8..8 + key.len()].copy_from_slice(key.as_bytes());
    e[24..32].copy_from_slice(&data);
    let crc = crc32_le(crc32_le(NVS_CRC_SEED, &e[0..4]), &e[8..32]);
    e[4..8].copy_from_slice(&crc.to_le_bytes());
    let start = 64 + index * 32;
    page[start..start + 32].copy_from_slice(&e);
    let byte = 32 + index / 4;
    let shift = (index % 4) * 2;
    page[byte] = (page[byte] & !(0b11 << shift)) | (0b10 << shift);
}

fn synthetic_partition() -> Vec<u8> {
    let mut page = vec![0xFFu8; PAGE_SIZE];
    // Header: state ACTIVE, sequence 0, format version 2, CRC over bytes 4..28.
    page[0..4].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    page[4..8].copy_from_slice(&0u32.to_le_bytes());
    page[8] = 0xFE;
    let crc = nvs_crc32(&page[4..28]);
    page[28..32].copy_from_slice(&crc.to_le_bytes());

    // Namespace table: "nvs.net80211" -> 1, "app" -> 2.
    put_entry(&mut page, 0, [0, 0x01, 1, 0xFF], "nvs.net80211", [1, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    put_entry(&mut page, 1, [0, 0x01, 1, 0xFF], "app", [2, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    // ns 1: u8 "ap.authmode" (synthetic value 0).
    put_entry(&mut page, 2, [1, 0x01, 1, 0xFF], "ap.authmode", [0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    // ns 1: string "sta.pswd" with an 8-byte synthetic placeholder payload (span 2).
    let payload = b"example\0";
    let mut data = [0xFFu8; 8];
    data[0..2].copy_from_slice(&(payload.len() as u16).to_le_bytes());
    data[4..8].copy_from_slice(&nvs_crc32(payload).to_le_bytes());
    put_entry(&mut page, 3, [1, 0x21, 2, 0xFF], "sta.pswd", data);
    page[64 + 4 * 32..64 + 4 * 32 + payload.len()].copy_from_slice(payload);
    let byte = 32 + 4 / 4;
    page[byte] = (page[byte] & !0b11) | 0b10; // entry 4 written
    // ns 2: u32 "boot_count".
    put_entry(&mut page, 5, [2, 0x04, 1, 0xFF], "boot_count", [3, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]);

    let mut partition = page;
    partition.extend(std::iter::repeat(0xFF).take(PAGE_SIZE)); // spare erased page
    partition
}

fn main() {
    let bytes = synthetic_partition();
    let partition = match parse_partition(&bytes) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("not an nvs partition: {e}");
            return;
        }
    };

    let summary = summarize::<16>(&partition, AuditPolicy::DEFAULT_MAX_PAGES);
    println!("pages with items: {}", summary.item_pages());
    for ns in summary.namespaces() {
        let name = ns.name();
        let shown = match &name {
            Some(k) => format!("{}", k.display(KeyRedaction::Full)),
            None => String::from("<undefined>"),
        };
        println!(
            "namespace {:3} {:15} keys={} blob_chunks={}",
            ns.index(),
            shown,
            ns.counts().keys(),
            ns.counts().blob_chunks()
        );
    }

    let mut scratch = [ItemRef::EMPTY; 256];
    let mut findings = FindingList::<32>::new();
    let report = assess(&partition, &AuditPolicy::new(), &mut scratch, |f| {
        findings.push(f);
    });
    println!("posture: {:?}", report.posture);
    for f in findings.iter() {
        println!("[{:?}] {}", f.severity(), f.display(KeyRedaction::LengthOnly));
    }
    if findings.dropped() > 0 {
        println!("{} findings not stored", findings.dropped());
    }
}
