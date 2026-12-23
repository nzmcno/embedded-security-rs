//! Audits two example datasets from the OpenThread documentation.
//!
//! They are written into the source because they are public. Do not pass the
//! dataset of a real network on a command line: it contains the network key and
//! would end up in the shell history. Read it from a file or standard input.

use embedded_sec_thread_dataset_audit::{
    audit_dataset_hex, Findings, Policy, Severity, MAX_FINDINGS,
};

// OpenThread v2026.12.0, src/cli/README_DATASET.md:761 and :768.
const ACTIVE: &str = "0e080000000000010000000300000f35060004001fffe0020839758ec8144b07fb\
0708fdf1f1add0797dc00510f366cec7a446bab978d90d27abe38f23030f4f70656e5468726561642d3539333801025938\
04103ca67c969efb0d0c74a4d8ee923b576c0c0402a0f7f8";
const PENDING: &str = "0e0800000000000100003308000000000002000034040000b512000300001a3506000400\
1fffe00208a74182f4d3f4de410708fd46c1b9e15955740510ed916e454d96fd00184f10a6f5c9e1d3030f4f70656e5468\
726561642d626666380102bff80410264f78414adc683191863d968f72d1b70c0402a0f7f8";

fn main() {
    for (name, text, policy) in [
        ("active", ACTIVE, Policy::active()),
        ("pending", PENDING, Policy::pending()),
    ] {
        let findings: Findings<MAX_FINDINGS> = audit_dataset_hex(text, &policy);
        let verdict = match findings.highest_severity() {
            Some(Severity::High) => "replace the credentials",
            Some(_) => "review",
            None => "pass",
        };
        println!("{name} dataset: {verdict}");
        for finding in findings.iter() {
            println!("  {finding}");
        }
    }
}
