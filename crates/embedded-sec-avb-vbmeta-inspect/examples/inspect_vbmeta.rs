//! Host example: describes the AVB metadata of an image file and lists findings.
//!
//! Usage: `inspect_vbmeta <top|chained|embedded> <image> [minimum-rollback-index]`
//!
//! `top` reads a vbmeta structure at the start of the file, the others look for a footer first.
//! Signatures are NOT verified. Partition names are printed, properties and command lines are not.
//! The exit code is 1 if the file cannot be read or a finding is High.

use std::process::ExitCode;

use embedded_sec_avb_vbmeta_inspect::{
    assess, parse_partition, parse_vbmeta, Descriptor, ImageRole, Policy, Severity,
};

const USAGE: &str =
    "usage: inspect_vbmeta <top|chained|embedded> <image> [minimum-rollback-index]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (role, path) = match args.get(..2) {
        Some([role, path]) => (role.as_str(), path),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let role = match role {
        "top" => ImageRole::TopLevel,
        "chained" => ImageRole::Chained,
        "embedded" => ImageRole::Embedded,
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let mut policy = Policy::new(role);
    if let Some(index) = args.get(2) {
        let Ok(index) = index.parse::<u64>() else {
            eprintln!("the rollback index must be an unsigned integer");
            return ExitCode::from(2);
        };
        policy = policy.with_minimum_rollback_index(index);
    }
    let input = match std::fs::read(path) {
        Ok(input) => input,
        Err(error) => {
            eprintln!("cannot read {path}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let parsed = if role == ImageRole::TopLevel {
        parse_vbmeta(&input)
    } else {
        parse_partition(&input)
    };
    let image = match parsed {
        Ok(image) => image,
        Err(error) => {
            eprintln!("nothing was judged: {error}");
            return ExitCode::FAILURE;
        }
    };

    println!("signature:      NOT VERIFIED ({:?})", image.algorithm());
    println!("rollback index: {}", image.rollback_index());
    for item in image.descriptors() {
        match item {
            Ok(located) => {
                let kind = match located.descriptor {
                    Descriptor::Hash(_) => "hash",
                    Descriptor::Hashtree(_) => "hashtree",
                    Descriptor::ChainPartition(_) => "chain",
                    _ => continue,
                };
                if let Some(name) = located.descriptor.partition_name() {
                    println!("{:>6} {kind:<8} {name}", located.offset);
                }
            }
            Err(error) => println!("{error}"),
        }
    }

    let report = assess(&image, &policy);
    for entry in report.iter() {
        println!("[{:?}] {entry}", entry.severity());
    }
    if report.highest_severity() == Some(Severity::High) {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
