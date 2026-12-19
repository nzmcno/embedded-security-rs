# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| `proptest` | dev | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | UNVERIFIED at exact version (dev-only) |
| `libfuzzer-sys` | fuzz harness only | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | UNVERIFIED (fuzz-only, separate package) |

No runtime dependencies.

Evaluated but not used: `lorawan` 0.9.0 (https://github.com/lora-rs/lora-rs), `license = "MIT"` in Cargo.toml; the crate tarball contains no LICENSE file (license text UNVERIFIED). No code was copied.

Specifications consulted (cited, not copied):

- LoRa Alliance, "LoRaWAN L2 1.0.4 Specification" (TS001-1.0.4), public download: §4.1–§4.4 (MAC message formats, MHDR, FHDR, FPort, MIC), §5 (MAC commands: CIDs and payload lengths), §6.2.4–§6.2.5 (join-request, join-accept).
- LoRa Alliance, "LoRaWAN 1.1 Specification": FOpts encryption, NFCntDown/AFCntDown, rejoin-request formats.
- LoRa Alliance, "RP002 Regional Parameters": source of the caller-supplied maximum MACPayload size (not embedded).
