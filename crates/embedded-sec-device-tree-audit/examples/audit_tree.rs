//! Finds the device trees in a file and prints what stands out.
//!
//! `cargo run --example audit_tree -- control|linux|both <file> [production|development]`
//!
//! The file can be a `.dtb` or a larger image that is not compressed.

use std::process::ExitCode;

use embedded_sec_device_tree_audit::{audit, find_trees, Context, DeviceStage, Purpose, Text};

const USAGE: &str = "usage: audit_tree control|linux|both <file> [production|development]";

fn main() -> ExitCode {
    let mut arguments = std::env::args_os().skip(1);
    let purpose = match arguments.next().as_deref().and_then(|word| word.to_str()) {
        Some("control") => Purpose::ControlTree,
        Some("linux") => Purpose::LinuxTree,
        Some("both") => Purpose::Both,
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    let Some(path) = arguments.next() else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    let stage = match arguments.next().as_deref().and_then(|word| word.to_str()) {
        Some("production") => DeviceStage::Production,
        Some("development") => DeviceStage::Development,
        _ => DeviceStage::Unknown,
    };
    let data = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("cannot read the file: {error}");
            return ExitCode::FAILURE;
        }
    };

    let context = Context::new().with_stage(stage);
    let mut read = 0;
    for place in find_trees(&data) {
        println!("device tree at offset {:#x}, {} bytes", place.offset, place.bytes.len());
        let report = match audit(place.bytes, purpose, &context) {
            Ok(report) => report,
            Err(error) => {
                println!("  not readable: {error}");
                continue;
            }
        };
        read += 1;
        if purpose != Purpose::LinuxTree {
            println!("  enforcement: {:?}", report.enforcement());
            for key in report.keys() {
                let algorithm = match key.algorithm() {
                    Text::Value(name) => name.to_string(),
                    _ => "no algorithm".into(),
                };
                println!("  key {}: {algorithm}, required: {:?}", key.name(), key.required());
            }
        }
        for finding in report.findings() {
            println!("  {finding}");
        }
        if !report.is_complete() {
            println!("  The audit is not complete.");
        }
    }
    if read == 0 {
        eprintln!("no readable device tree found");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
