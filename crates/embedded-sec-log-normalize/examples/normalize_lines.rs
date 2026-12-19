//! Normalizes a few synthetic log lines and prints JSON Lines with redaction.
//! Authored, not executed.

use embedded_sec_log_normalize::{normalize, write_json_line, ExportPolicy, Limits};

fn main() {
    let lines: &[&[u8]] = &[
        b"<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut=\"3\" eventSource=\"Application\" eventID=\"1011\"] An application event",
        b"<34>Oct 11 22:14:15 mymachine su: 'su root' failed",
        b"\x1b[0;31mE (5123) ota: image verify failed\x1b[0m",
        b"level=warn ts=2024-02-29T12:00:00Z msg=\"retrying\" user=device-01 token=abc123",
        b"not a recognised line",
    ];
    let redact: &[&[u8]] = &[b"password", b"token"];
    let policy = ExportPolicy::new(redact).with_max_fields(16);
    for line in lines {
        match normalize(line, &Limits::DEFAULT) {
            Ok(record) => {
                let mut out = String::new();
                match write_json_line(&record, &policy, &mut out) {
                    Ok(_) => print!("{out}"),
                    Err(e) => eprintln!("export failed: {e}"),
                }
            }
            Err(e) => eprintln!("skipped line: {e}"),
        }
    }
}
