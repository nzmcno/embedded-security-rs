//! Line framing through the public API with synthetic serial streams.

use embedded_sec_serial_records::{
    Delimiter, LineConfig, LineFramer, OverflowPolicy, RecordFlags, Redaction, TrafficMonitor,
};

/// Feeds `chunks` (each at timestamp = its index) and returns `(data, flags)` per record,
/// followed by a final flush.
fn run<const N: usize>(config: LineConfig<'_>, chunks: &[&[u8]]) -> Vec<(Vec<u8>, RecordFlags)> {
    let mut framer = LineFramer::<N>::new(config).unwrap();
    let mut out = Vec::new();
    for (t, chunk) in chunks.iter().enumerate() {
        framer.feed(chunk, t as u64, |r| out.push((r.data.to_vec(), r.flags)));
    }
    if let Some(r) = framer.flush(u64::MAX) {
        out.push((r.data.to_vec(), r.flags));
    }
    out
}

/// A synthetic boot log; the credential is fake.
const LOG: &[u8] = b"boot: rom ok\r\nuser=admin password=hunter2 x\r\n\r\nwifi: token=AbC123\r\npartial";

#[test]
fn every_two_way_split_gives_identical_records() {
    const SECRETS: &[&[u8]] = &[b"password=", b"token="];
    let config = LineConfig::new(Delimiter::CrLf).with_redaction(Redaction::new(SECRETS).unwrap());
    let whole = run::<64>(config, &[LOG]);
    let texts: Vec<&[u8]> = whole.iter().map(|(d, _)| d.as_slice()).collect();
    assert_eq!(
        texts,
        [
            &b"boot: rom ok"[..],
            b"user=admin password=******* x",
            b"",
            b"wifi: token=******",
            b"partial",
        ]
    );
    assert!(whole[4].1.unterminated);
    for split in 0..=LOG.len() {
        let (a, b) = LOG.split_at(split);
        assert_eq!(run::<64>(config, &[a, b]), whole, "split at {split}");
    }
}

#[test]
fn byte_by_byte_equals_whole_for_split_policy() {
    let config = LineConfig::new(Delimiter::AnyNewline).with_overflow(OverflowPolicy::Split);
    let whole = run::<5>(config, &[LOG]);
    let bytes: Vec<&[u8]> = LOG.chunks(1).collect();
    assert_eq!(run::<5>(config, &bytes), whole);
    // Every record fits the 5-byte buffer.
    assert!(whole.iter().all(|(d, _)| d.len() <= 5));
}

#[test]
fn truncation_never_emits_discarded_bytes() {
    const SECRETS: &[&[u8]] = &[b"password="];
    let config = LineConfig::new(Delimiter::CrLf).with_redaction(Redaction::new(SECRETS).unwrap());
    // The 16-byte buffer cuts the second line inside "password=": the pattern is not complete
    // in the stored prefix, and the remainder (containing the secret) is discarded.
    let out = run::<16>(config, &[LOG]);
    assert_eq!(out[1].0, b"user=admin passw");
    assert!(out[1].1.truncated);
    assert!(!out.iter().any(|(d, _)| d.windows(7).any(|w| w == b"hunter2")));
}

#[test]
fn baud_mismatch_heuristic_on_garbage() {
    let mut framer = LineFramer::<32>::new(LineConfig::default()).unwrap();
    // Synthetic pattern resembling wrong-baud reception: mostly 0x00 / 0xFF / 0xF8.
    let mut noise = Vec::new();
    for i in 0..200u32 {
        noise.push(match i % 4 {
            0 | 1 => 0xFF,
            2 => 0x00,
            _ => 0xF8,
        });
    }
    framer.feed(&noise, 0, |_| {});
    let d = framer.diagnostics();
    // 150 of 200 data bytes are 0x00/0xFF -> 750 permille.
    assert_eq!(d.garbage_permille(), 750);
    assert!(d.baud_mismatch_suspected(64, 500));
    // Overlong: everything beyond 32 bytes was discarded in the partial line.
    assert_eq!(d.discarded_bytes, 168);
}

#[test]
fn clean_text_does_not_trigger_heuristic() {
    let mut framer = LineFramer::<64>::new(LineConfig::new(Delimiter::CrLf)).unwrap();
    for _ in 0..10 {
        framer.feed(LOG, 0, |_| {});
    }
    assert_eq!(framer.diagnostics().garbage_permille(), 0);
    assert!(!framer.diagnostics().baud_mismatch_suspected(64, 100));
}

#[test]
fn traffic_monitor_with_framer() {
    let mut framer = LineFramer::<64>::new(LineConfig::default()).unwrap();
    let mut traffic = TrafficMonitor::new(500, 1000).unwrap();
    let chunks: [(&[u8], u64); 3] = [(b"a\n", 0), (b"b\n", 100), (b"c\n", 2_000)];
    let mut records = 0;
    for (chunk, t) in chunks {
        traffic.observe(chunk.len(), t);
        framer.feed(chunk, t, |_| records += 1);
    }
    assert_eq!(records, 3);
    assert_eq!(traffic.stats().idle_gaps, 1);
    assert_eq!(traffic.stats().longest_gap_ms, 1_900);
    assert_eq!(traffic.stats().max_window_bytes, 4);
}
