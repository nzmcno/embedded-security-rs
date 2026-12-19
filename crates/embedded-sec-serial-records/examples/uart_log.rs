//! Frames a synthetic UART console log delivered in irregular chunks, masks a fake credential
//! and prints records plus link diagnostics. No hardware is touched.

use embedded_sec_serial_records::{Delimiter, LineConfig, LineFramer, Redaction, TrafficMonitor};

const SECRETS: &[&[u8]] = &[b"password=", b"psk="];

fn main() -> Result<(), embedded_sec_serial_records::Error> {
    // (bytes, receive time in ms) as a UART driver might deliver them.
    let chunks: [(&[u8], u64); 4] = [
        (b"boot: rom ok\r\nwifi: ss", 0),
        (b"id=lab-net psk=not-a-real-secret\r", 3),
        (b"\nlogin: password=example123 ok\r\n", 1_250),
        (b"panic: \xFF\xFF\x00 halt", 1_260),
    ];

    let config =
        LineConfig::new(Delimiter::CrLf).with_redaction(Redaction::new(SECRETS)?);
    let mut framer = LineFramer::<128>::new(config)?;
    let mut traffic = TrafficMonitor::new(1_000, 1_000)?;

    for (bytes, now_ms) in chunks {
        traffic.observe(bytes.len(), now_ms);
        framer.feed(bytes, now_ms, |record| {
            println!(
                "#{} [{}..{} ms] {:?} redactions={}",
                record.seq,
                record.start_ms,
                record.end_ms,
                record.as_str().unwrap_or("<non-UTF-8>"),
                record.redactions
            );
        });
    }
    if let Some(record) = framer.flush(2_000) {
        println!(
            "#{} (unterminated, {} bytes, utf8={})",
            record.seq,
            record.data.len(),
            !record.flags.invalid_utf8
        );
    }

    let d = framer.diagnostics();
    println!(
        "records={} bytes={} garbage={}‰ baud-mismatch-suspected(heuristic)={}",
        d.records,
        d.bytes,
        d.garbage_permille(),
        d.baud_mismatch_suspected(16, 300)
    );
    let t = traffic.stats();
    println!(
        "chunks={} idle_gaps={} longest_gap={} ms peak≈{} B/s",
        t.chunks,
        t.idle_gaps,
        t.longest_gap_ms,
        traffic.peak_bytes_per_second()
    );
    Ok(())
}
