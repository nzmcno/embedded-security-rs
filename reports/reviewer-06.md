# reviewer-06 — independent static review (2026-12-19)

Reading-only review. Nothing was compiled, run or tested; the confidence
levels below are estimates, not compilation results.

## embedded-sec-service-inventory

Files read: Cargo.toml, src/{lib,error,text,record,inventory,diff,export,serde_impl}.rs,
tests/{public_api,properties}.rs, examples/record_and_export.rs, README.md,
docs/{design,validation}.md, THIRD_PARTY_NOTICES.md.

| Location | Issue | Status |
|---|---|---|
| THIRD_PARTY_NOTICES.md | transitive `serde_core =1.0.230` (pulled by `serde` 1.0.230) not listed | fixed (added, license and MSRV checked in local registry) |
| src/serde_impl.rs | `core::net::IpAddr: Serialize` with `default-features = false`? | verified OK: `serde_core-1.0.230/src/ser/impls.rs:734` is under `cfg(any(feature = "std", not(no_core_net)))`; `no_core_net` only for rustc < 1.77 |
| src/serde_impl.rs | derive needs `features = ["derive"]`? | not applicable: impls are hand-written, no derive used |
| src/inventory.rs:98 | `[const { None }; N]` | OK: inline const stable since 1.79 (< MSRV 1.81); needed because `ServiceRecord` is not Copy |
| src/serde_impl.rs:65 | `Serialize for ServiceRecord` emits full address and banner bytes (no redaction) | open (design/documentation) |
| Cargo.toml dev-deps | proptest 1.12 needs Rust 1.88 for host tests | open, already documented |

Hand-checked: JSON escape vector (`\u0000`, `\u007f`, `\u00ff`), the exact
JSONL line, IPv4 /0, /25, /32, /200 and IPv6 /0, /32, /64, /128, /255 masks,
RFC 5952 text `2001:db8:0:1::/64`, diff (1 added, 1 removed, 1 changed) and
expiry counts, query counts.

Compile confidence (estimate): high.

## embedded-sec-i2c-inventory

Files read: Cargo.toml, src/{lib,error,address,record,inventory,probe}.rs,
tests/{mock_scan,properties}.rs, examples/allowlist_scan.rs, README.md,
docs/{design,validation}.md, THIRD_PARTY_NOTICES.md.

Upstream API verified via docs.rs source:
- embedded-hal 1.0.0 `src/i2c.rs`: `Error::kind`, `ErrorKind::{Bus,
  ArbitrationLoss, NoAcknowledge(_), Overrun, Other}` (`#[non_exhaustive]`),
  `NoAcknowledgeSource::{Address, Data, Unknown}`, `impl Error for ErrorKind`,
  `ErrorType`, `SevenBitAddress = u8`, `Operation::{Read, Write}`,
  `I2c::transaction` required, `read`/`write`/`write_read` provided. All
  uses in src/probe.rs, tests and example match.
- embedded-hal-mock 0.11.1 `src/eh1/i2c.rs`, `src/common.rs`, `Cargo.toml`:
  `Mock = Generic<Transaction>`, `Mock::new(&[..])` (IntoIterator of
  `&Transaction`), `done(&mut self)`, `Transaction::write(u8, Vec<u8>)`,
  `::read(u8, Vec<u8>)`, `.with_error(ErrorKind)`, mock error type
  `ErrorKind`; mock overrides `read`/`write` (no transaction_start/end
  needed); `read` asserts buffer length equals response length (1 == 1 in
  all tests); feature `eh1` exists, so `default-features = false, features =
  ["eh1"]` is valid. All uses match.

| Location | Issue | Status |
|---|---|---|
| src/inventory.rs:50 | `[None; N]` in const fn | OK: `Option<DeviceRecord>` is Copy |
| tests/mock_scan.rs | every mock ends with `.done()` (drop without it panics in 0.11) | OK |
| src/probe.rs:144 | `classify` exposes `embedded_hal::i2c::ErrorKind` in the public API | note only (adapter crate; an embedded-hal major bump is breaking) |

Hand-checked: insert/refresh/change/stale counters (obs 4, resp 3,
first_seen 5), sweep of 0x08..=0x77 = 112 targets (111 absent), budget
(2 probed, 1 skipped), capacity exhaustion after both transactions consumed,
Display strings (`0x080`, `0x48`, `0x000 (10-bit)`).

Definite errors: none found; no code edits. Compile confidence (estimate): high.
