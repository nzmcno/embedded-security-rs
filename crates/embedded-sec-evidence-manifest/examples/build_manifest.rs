//! Builds a synthetic manifest and prints its canonical JSON and
//! `sha256sum` form. Host example (std used for printing only). Authored,
//! not executed.

use embedded_sec_evidence_manifest::{ArtifactKind, Entry, Error, Manifest, Sensitivity};

fn main() -> Result<(), Error> {
    // Digests would come from a streaming hasher over the real artifacts;
    // these are synthetic placeholder bytes.
    let fw_digest = [0x11u8; 32];
    let dump_digest = [0x22u8; 32];

    let mut manifest = Manifest::<8>::new("CASE-2026-001", "embedded-sec-demo/0.1", 1_798_761_600)?;
    manifest.push(
        Entry::new("fw/app.bin", ArtifactKind::FirmwareImage, 65_536, fw_digest)?
            .with_acquired_at(1_798_675_200)?
            .with_source("synthetic test image")?,
    )?;
    manifest.push(
        Entry::new("dumps/flash.bin", ArtifactKind::FlashDump, 4_194_304, dump_digest)?
            .with_sensitivity(Sensitivity::Restricted),
    )?;

    let mut json = String::new();
    manifest.write_canonical_json(&mut json)?;
    println!("{json}");

    let mut sums = String::new();
    manifest.write_sha256sum(&mut sums)?;
    print!("{sums}");

    let check = manifest.verify("fw/app.bin", 65_536, &fw_digest)?;
    println!("fw/app.bin verified: {}", check.is_match());
    Ok(())
}
