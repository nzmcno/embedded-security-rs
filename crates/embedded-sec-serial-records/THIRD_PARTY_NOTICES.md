# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| cobs | optional runtime (feature `cobs`), `default-features = false` | 0.4 | MIT OR Apache-2.0 | https://github.com/jamesmunns/cobs.rs (tag v0.4.0) | 2026-12-19: `license` field in Cargo.toml at tag v0.4.0 and crates.io metadata; LICENSE files not individually inspected |
| thiserror | transitive via `cobs` 0.4 (`default-features = false`) | ^2 (cobs' requirement) | MIT OR Apache-2.0 | https://crates.io/crates/thiserror | 2026-12-19: crates.io metadata only (UNVERIFIED file-level) |
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | UNVERIFIED |
| libfuzzer-sys | fuzz harness only (`fuzz/`) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | UNVERIFIED |

Without the `cobs` feature the package has no runtime dependencies.

API used from `cobs` 0.4.0 (verified against `src/dec.rs` at tag v0.4.0, 2026-12-19):
`DecoderState::{Idle, Grab, GrabChain}`, `DecoderState::feed(&mut self, u8) ->
Result<DecodeResult, DecodeError>`, `DecodeResult::{NoData, DataStart, DataContinue(u8),
DataComplete}`. `cobs` 0.5.x is not used: it declares `rust-version` 1.86/1.87 and edition 2024.

Specifications consulted (cited, not copied):

- RFC 1055, "A Nonstandard for Transmission of IP Datagrams over Serial Lines: SLIP",
  https://www.rfc-editor.org/rfc/rfc1055
- S. Cheshire, M. Baker, "Consistent Overhead Byte Stuffing", IEEE/ACM Transactions on
  Networking 7(2), 1999, http://www.stuartcheshire.org/papers/COBSforToN.pdf

Crates reviewed but not used: `corncobs` (MPL-2.0, file-level copyleft), `serial-line-ip`
0.5.0 (MIT OR Apache-2.0; behaviour unsuitable, see design), `slip-codec` 0.4.0 (MIT; std-only).
No code was copied from any of them.
