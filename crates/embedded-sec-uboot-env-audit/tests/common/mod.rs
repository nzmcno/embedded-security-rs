//! Builders for synthetic environments. All names, values and addresses are invented; addresses
//! are documentation addresses (RFC 5737).
#![allow(dead_code)] // each test binary uses a different subset

use embedded_sec_uboot_env_audit::{
    audit_text, crc32, Context, Finding, FindingKind, Layout, Report, Severity,
};

/// Size of the blocks in these tests.
pub const SIZE: usize = 512;

/// Layout of [`block`].
pub fn single() -> Layout {
    Layout::new().with_size(SIZE).with_redundant(false)
}

/// Layout of [`redundant_block`].
pub fn redundant() -> Layout {
    Layout::new().with_size(SIZE).with_redundant(true)
}

/// Header and body, padded to `size` with 0xFF. The CRC is little-endian.
pub fn raw_block(flag: Option<u8>, body: &[u8], size: usize) -> Vec<u8> {
    let mut covered = body.to_vec();
    let header = 4 + usize::from(flag.is_some());
    assert!(header + body.len() <= size, "body too long for the test");
    covered.resize(size - header, 0xFF);
    let mut block = crc32(&covered).to_le_bytes().to_vec();
    block.extend(flag);
    block.extend(covered);
    block
}

/// Entries with NUL after each and an end marker.
pub fn body(entries: &[&str]) -> Vec<u8> {
    let mut body = Vec::new();
    for entry in entries {
        body.extend_from_slice(entry.as_bytes());
        body.push(0);
    }
    body.push(0);
    body
}

pub fn block(entries: &[&str]) -> Vec<u8> {
    raw_block(None, &body(entries), SIZE)
}

pub fn redundant_block(flag: u8, entries: &[&str]) -> Vec<u8> {
    raw_block(Some(flag), &body(entries), SIZE)
}

/// Audit text without any context.
pub fn audit(text: &str) -> Report<'_> {
    audit_text(text.as_bytes(), &Context::new())
}

pub fn kinds(report: &Report<'_>) -> Vec<FindingKind> {
    report.findings().iter().map(|found| found.kind).collect()
}

pub fn find<'a>(report: &Report<'a>, kind: FindingKind) -> Option<Finding<'a>> {
    report
        .findings()
        .iter()
        .find(|found| found.kind == kind)
        .copied()
}

pub fn has(report: &Report<'_>, kind: FindingKind) -> bool {
    find(report, kind).is_some()
}

pub fn severity(report: &Report<'_>, kind: FindingKind) -> Option<Severity> {
    find(report, kind).map(|found| found.severity)
}
