# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies.

Specifications consulted (cited by section, paraphrased, not copied):

- Universal Serial Bus Specification Revision 2.0, chapter 5 (§5.5.3, §5.6.3, §5.7.3, §5.8.3 packet sizes) and chapter 9 (§9.4.3, §9.5, §9.6.1–§9.6.7, Tables 9-5, 9-8, 9-10, 9-12, 9-13, 9-14).
- USB Interface Association Descriptor Engineering Change Notice.
- Universal Serial Bus 3.x Specification, §9.6 (BOS, SuperSpeed `bMaxPacketSize0` exponent, endpoint companion) — only header sizes and code points used.
- USB Device Class Definition for Device Firmware Upgrade 1.1 (class 0xFE, subclass 0x01, functional descriptor layout used in a synthetic fixture).
- Device Class Definition for HID 1.11, §4.2–§4.3 (boot interface subclass/protocol codes), §6.2.1 (HID descriptor size).
- USB-IF "Defined Class Codes" (https://www.usb.org/defined-class-codes) — factual code points.

Existing crates reviewed (not used, no code copied): universal_serial_bus_host 0.2.0, usb-descriptor-decoder 0.1.0, usb-device 0.3.3, nusb 0.2.9, rusb 0.9.4, usbd-hid 0.10.2. See `docs/design.md`.
