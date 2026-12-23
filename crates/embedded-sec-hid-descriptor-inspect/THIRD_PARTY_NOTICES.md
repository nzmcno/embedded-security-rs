# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies.

Specifications consulted (cited by section, paraphrased, not copied):

- Device Class Definition for Human Interface Devices (HID) Version 1.11: §5.8 and §6.2.2.1–§6.2.2.8 (item format, Main/Global/Local items, Push/Pop, Report ID rules), Appendix B.1 (boot keyboard report layout), Appendix E.6 (example keyboard report descriptor), Appendix E.10 (example mouse report descriptor).
- HID Usage Tables: page numbers 0x01, 0x07, 0x08, 0x09, 0x0C, 0x0D, 0xFF00–0xFFFF and Generic Desktop / Consumer usage IDs used for classification (factual identifiers).

Test vector provenance: `tests/fixtures/mod.rs::BOOT_KEYBOARD` is the 63-byte
example keyboard report descriptor from HID 1.11 Appendix E.6, transcribed as
a functional test vector with per-item comments and a citation.
`tests/fixtures/mod.rs::MOUSE` is byte-for-byte the 50-byte example mouse
report descriptor from HID 1.11 Appendix E.10. All other fixtures are
hand-built and synthetic.

Existing crates reviewed (not used, no code copied): hidreport 0.6.0 (MIT),
hidparser 2.0.0 (BSD-2-Clause-Patent), hidder-core 0.1.0 (MIT OR Apache-2.0),
hid-report 1.0.0 (MIT OR Apache-2.0), hid-types 0.2.2 (MIT), usbd-hid 0.10.2,
universal_serial_bus_host 0.2.0. See `docs/design.md`.
