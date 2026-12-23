//! No text of the input or of the policy may stand in any output.

mod common;

use common::{CURRENT, EVERYTHING, EVERY_SECRET, PRIVATE, PUBLIC};
use embedded_sec_rsyncd_config_audit::{audit, Policy, SecretsText};

/// Everything that a caller can print.
fn output(config: &[u8], secrets: &[SecretsText<'_>], policy: &Policy<'_>) -> String {
    let findings = audit::<256>(config, secrets, policy);
    let mut output = format!("{findings:?} {policy:?} {secrets:?}");
    for finding in findings.iter() {
        output.push_str(&format!("\n{finding}\n{finding:?}\n{finding:#?}"));
    }
    output
}

/// Fails if eight characters in a row of a private text stand in the output.
fn check(output: &str, about: usize) {
    for text in PRIVATE {
        // All of them are ASCII.
        for start in 0..=text.len() - 8 {
            let part = &text[start..start + 8];
            assert!(!output.contains(part), "{part} at {about}");
        }
    }
}

#[test]
fn whole_text() {
    assert!(PRIVATE.iter().all(|text| text.len() >= 8));
    let policy = Policy::new().with_public_modules(PUBLIC);
    let output = output(EVERYTHING.as_bytes(), &EVERY_SECRET, &policy);
    assert!(output.contains("RSY-SECRET-EXAMPLE"));
    check(&output, 0);
}

#[test]
fn damaged_text() {
    let policy = Policy::new()
        .with_version(CURRENT)
        .with_public_modules(PUBLIC);
    let config = EVERYTHING.as_bytes();
    for index in (0..config.len()).step_by(23) {
        check(&output(&config[..index], &EVERY_SECRET, &policy), index);
        check(&output(&config[index..], &EVERY_SECRET, &policy), index);
        for byte in *b"\n=[\\%\xff" {
            let mut damaged = config.to_vec();
            damaged[index] = byte;
            check(&output(&damaged, &EVERY_SECRET, &policy), index);
        }
    }
}

#[test]
fn texts_in_the_wrong_place() {
    // Somebody passes the secrets as the configuration and the other way round.
    let policy = Policy::new();
    let passwords = b"falconer:changeme\nstarling = Zk3-wombat-95-Tr\n[pangolin:changeme]\n";
    let swapped = [SecretsText::new("/unused/mongoose", EVERYTHING.as_bytes())];
    check(&output(passwords, &swapped, &policy), 0);
}
