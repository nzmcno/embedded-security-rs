# Report reviewer-07 (independent static review)

Date: 2026-12-19. Method: static reading only. Nothing was compiled, run,
tested or fuzzed. Validation: NOT_RUN. Confidence figures below are estimates,
not compilation results.

Scope: `crates/embedded-sec-capture-records`, `crates/embedded-sec-capture-redaction`
(every file in `src/`, `tests/`, `examples/`, `fuzz/`, plus Cargo.toml, README,
docs, THIRD_PARTY_NOTICES).

## Upstream API checks

- embedded-io 0.6.1 (docs.rs): `trait Write: ErrorType` with required
  `write(&mut self, buf: &[u8]) -> Result<usize, Self::Error>` and
  `flush(&mut self) -> Result<(), Self::Error>`; provided `write_all` panics
  if `write` returns `Ok(0)`. `ErrorType { type Error: Error; }`,
  `trait Error: Debug { fn kind(&self) -> ErrorKind; }`; `ErrorKind` and
  `Infallible` implement it. The crate's own loop and `W::Error: Debug` use
  match the 0.6.1 API.
- hmac 0.12.1 (docs.rs source): `pub use digest::Mac; pub use optim::{Hmac, HmacCore};`,
  `#![no_std]`, depends on `digest 0.10.3` with feature `mac`, no default
  features. digest 0.10.7 (local): `Mac::new_from_slice` (where `Self: KeyInit`),
  `update`, `finalize -> CtOutput`; `CoreWrapper<T>: KeyInit + MacMarker` when
  `T` is. The code imports only `Mac`, so `new_from_slice`/`update` are
  unambiguous (importing `KeyInit` too would make `new_from_slice` ambiguous).

## embedded-sec-capture-records

| Location | Issue | Status |
|---|---|---|
| `src/sink.rs` (EmbeddedIoSink) | `#[derive(Debug)]` printed the wrapped writer; for `&mut [u8]` that is the packet buffer (violates redacting-Debug rule) | Fixed: manual `Debug` printing `EmbeddedIoSink { .. }` |
| `src/sink.rs` tests | Adapter had no test | Added feature-gated test with mock 0.6 writer (short writes, `Io`, `WriteZero`, empty input, redacted Debug) |
| `src/reader.rs:242-354` | Tuple-array literals with `&[u8; N]` of different N | Not an error: the parameter type `&[(u32,u32,u32,u32,&[u8])]` propagates through `&[..]`, the array and the tuple into each field, so each element is coerced. Unchanged |
| `src/writer.rs:78,109,110,118` | `?` on `WriteError<_>` with inferred `E` | Not an error: only the reflexive `From` impl unifies. Unchanged |
| `src/linktype.rs` | `LinkType::Other(1) != LinkType::Ethernet` even though both encode as 1 | Open (design note) |

Hand derivations rechecked: LE/BE file headers, record header (123456 µs =
0x1E240), metadata bytes (RSSI -42 = 0xD6), FCS field 0x2400_0001, timestamp
splits, reader truncation/limit cases, writer capacity arithmetic. All correct.

Definite errors fixed: 1 (standards: Debug leak). Confidence it compiles: high (estimate).

## embedded-sec-capture-redaction

| Location | Issue | Status |
|---|---|---|
| `src/pseudonym.rs:72-77` | HMAC usage against hmac 0.12 / digest 0.10 | Verified: no change |
| `src/redactor.rs:9` | `type Walker = fn(&mut [u8], &mut Ctx<'_>) -> usize` | Valid (elision scope inside fn-pointer type); walkers use only late-bound lifetimes |
| `src/walk.rs:566-598` | `Ctx` holding `&p` while `p` is mutated afterwards | Valid under NLL (shadowed, no drop glue) |
| tests | `RedactionPolicy` (`#[non_exhaustive]`) fields assigned from integration tests | Allowed (only struct-literal construction is forbidden) |
| `src/report.rs:81` | `Unparsed` pub struct not `#[non_exhaustive]` | Open (API evolution) |
| `tests/pseudonymize.rs:29-46` | Inequality of HMAC outputs is probabilistic, not hand-derivable | Open (acceptable) |

Hand derivations rechecked: IPv4 checksum 0x8E90 and 0x7ACD after zeroing,
prefix masks (/1, /20, /23, /31, /48), every offset and new_len in
`tests/ethernet.rs` and `tests/ieee80211.rs` (VLAN/QinQ, TCP data offset, IPv4
options/IHL, IPv6 HbH+Fragment, ARP, 802.11 FC decoding for data/QoS/HTC/
A-MSDU/null/ACK/RTS/beacon/extension, radiotap), the VLAN and IPv6 extension
limit unit tests, and strict-policy idempotence. All consistent with the code.
The author's flagged tuple-array coercion pattern does not occur in this crate.

Definite errors fixed: 0. Confidence it compiles (default and `pseudonymize`): high (estimate).

## Files changed

- `crates/embedded-sec-capture-records/src/sink.rs`
- `crates/embedded-sec-capture-records/docs/validation.md` (static review section appended)
- `crates/embedded-sec-capture-redaction/docs/validation.md` (static review section appended)
- `reports/reviewer-07.md`
