//! Host example: describes a SUIT envelope from a file and lists findings.
//!
//! Usage: `inspect_suit <envelope.suit> [current-sequence-number]`
//!
//! Signatures are NOT verified. URIs and identifiers are not printed. The exit
//! code is 1 if the file cannot be described or a finding is High.

use std::process::ExitCode;

use embedded_sec_suit_manifest_inspect::{assess, parse, AssessPolicy, Section, Severity};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(path) = args.first() else {
        eprintln!("usage: inspect_suit <envelope.suit> [current-sequence-number]");
        return ExitCode::from(2);
    };
    let mut policy = AssessPolicy::new();
    if let Some(number) = args.get(1) {
        let Ok(number) = number.parse::<u64>() else {
            eprintln!("the sequence number must be an unsigned integer");
            return ExitCode::from(2);
        };
        policy = policy.with_minimum_sequence_number(number);
    }
    let input = match std::fs::read(path) {
        Ok(input) => input,
        Err(error) => {
            eprintln!("cannot read {path}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let envelope = match parse(&input) {
        Ok(envelope) => envelope,
        Err(error) => {
            eprintln!("cannot be described: {error}");
            return ExitCode::FAILURE;
        }
    };

    println!("signatures:      NOT VERIFIED");
    if let Some(authentication) = envelope.authentication() {
        for entry in authentication.authenticators() {
            println!("block {}:         {:?}, {:?}", entry.block, entry.kind, entry.algorithm);
        }
    }
    println!("manifest digest: {:?}", envelope.check_manifest_digest());
    if let Some(manifest) = envelope.manifest() {
        println!("sequence number: {:?}", manifest.sequence_number());
        println!("components:      {}", manifest.component_count());
    }
    for section in Section::ALL {
        for step in envelope.commands(section).into_iter().flatten() {
            let indent = step.level() * 2;
            println!("{section}:{:indent$}{} @{}", "", step.command(), step.offset());
        }
    }

    let findings = assess(&envelope, &policy);
    for finding in findings.iter() {
        println!("[{:?}] {finding}", finding.severity());
    }
    if findings.highest_severity() == Some(Severity::High) {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
