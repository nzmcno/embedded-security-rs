//! Audits both codes of one synthetic device label under both policies.
//!
//! The codes are written into the source because they are public test values.
//! Do not pass real codes on a command line: they contain the passcode and
//! would end up in the shell history.

use embedded_sec_matter_onboarding_audit::{
    audit_manual_text, audit_qr_text, Findings, Policy, Severity,
};

// Matter SDK, docs/getting_started/first_example.md and
// src/setup_payload/python/README.md at tag v1.6.1.0.
const QR_TEXT: &str = "MT:-24J0AFN00KA0648G00";
const MANUAL_CODE: &str = "3497-011-2332";

fn report(label: &str, findings: &Findings<16>) {
    let verdict = match findings.highest_severity() {
        Some(Severity::High) => "reject",
        Some(_) => "review",
        None => "pass",
    };
    println!("{label}: {verdict}");
    for finding in findings.iter() {
        println!("  {finding}");
    }
}

fn main() {
    for (name, policy) in [
        ("production", Policy::production()),
        ("development", Policy::development()),
    ] {
        println!("== {name}");
        report("QR code", &audit_qr_text(QR_TEXT, &policy));
        report("manual code", &audit_manual_text(MANUAL_CODE, &policy));
    }
}
