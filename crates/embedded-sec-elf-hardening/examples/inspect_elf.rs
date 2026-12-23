//! Host example: print the summary and findings for an ELF file you may analyse.
//!
//! Usage: `cargo run --example inspect_elf -- path/to/app.elf`

use std::error::Error;

use embedded_sec_elf_hardening::{analyze, parse, Limits, Policy};

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args_os().nth(1).ok_or("usage: inspect_elf <file>")?;
    let bytes = std::fs::read(path)?;
    let elf = parse(&bytes, Limits::DEFAULT)?;
    let analysis = analyze(&elf, &Policy::DEFAULT);

    let summary = analysis.summary();
    println!(
        "{} {} {} ({:?}), entry 0x{:x}, severities for: {}",
        summary.class,
        summary.endian,
        summary.machine,
        summary.elf_type,
        summary.entry,
        summary.environment
    );
    for segment in elf.segments() {
        println!(
            "segment {}: {:?} vaddr 0x{:x} memsz 0x{:x} r={} w={} x={}",
            segment.index,
            segment.kind,
            segment.vaddr,
            segment.memsz,
            segment.flags.readable(),
            segment.flags.writable(),
            segment.flags.executable()
        );
    }
    for finding in analysis.findings() {
        println!("{finding}");
    }
    Ok(())
}
