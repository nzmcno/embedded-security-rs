//! Prints what is in a FIT, what is signed, and what stands out.
//!
//! `cargo run --example inspect_fit -- image.itb [u-boot.dtb]`

use std::process::ExitCode;

use embedded_sec_fit_image_inspect::{inspect, List, Policy, Text};

fn show(text: Text<'_>) -> String {
    match text {
        Text::Missing => "-".into(),
        Text::Unterminated => "(damaged)".into(),
        Text::Value(name) => name.to_string(),
    }
}

fn main() -> ExitCode {
    let mut arguments = std::env::args_os().skip(1);
    let Some(path) = arguments.next() else {
        eprintln!("usage: inspect_fit <image.itb> [control.dtb]");
        return ExitCode::FAILURE;
    };
    let fit = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("cannot read the image: {error}");
            return ExitCode::FAILURE;
        }
    };
    let control = match arguments.next().map(std::fs::read).transpose() {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("cannot read the control device tree: {error}");
            return ExitCode::FAILURE;
        }
    };
    let report = match inspect(&fit, control.as_deref(), &Policy::DEFAULT) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("not a readable FIT: {error}");
            return ExitCode::FAILURE;
        }
    };

    for image in report.fit().images() {
        println!(
            "image {}: type {}, arch {}, os {}, compression {}",
            image.name(),
            show(image.image_type()),
            show(image.arch()),
            show(image.os()),
            show(image.compression()),
        );
        for hash in image.hashes() {
            println!("  {}: {}", hash.name(), show(hash.node().text("algo")));
        }
    }
    for configuration in report.fit().configurations() {
        println!("configuration {}", configuration.name());
        for property in configuration.references() {
            print!("  {}:", property.name);
            if let List::Strings(names) = property.images {
                for name in names {
                    print!(" {name}");
                }
            }
            println!();
        }
        for signature in configuration.signatures() {
            println!(
                "  {}: {}, key name {}, {}",
                signature.name(),
                show(signature.algorithm_text()),
                show(signature.key_name_hint()),
                if signature.value().is_some() { "has a value (not verified)" } else { "no value" },
            );
        }
    }
    let summary = report.summary();
    println!("signing: {:?}, enforcement: {:?}", summary.signing, summary.enforcement);
    for finding in report.findings() {
        println!("{finding}");
    }
    if !report.is_complete() {
        println!("The analysis is not complete.");
    }
    ExitCode::SUCCESS
}
