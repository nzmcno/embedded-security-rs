# reviewer-01 — independent static review (wave 6)

Date: 2026-12-19. Method: reading only. No cargo, rustc, rustfmt, tests,
examples or scripts were run; no state-changing git commands. Every
"compiles" judgement below is an **estimate**, not a compilation result.

Assigned crates: `embedded-sec-wifi-channel-metrics`,
`embedded-sec-wifi-inventory`, `embedded-sec-pcapng-stream`.

## embedded-sec-wifi-channel-metrics

Read: `Cargo.toml`, `src/{lib,error,channel,observation,histogram,window,stats,overlap,tracker}.rs`,
`tests/{api,properties}.rs`, `examples/channel_survey.rs`, `README.md`,
`docs/{design,validation}.md`, `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`, `AGENTS.md`.

Definite errors fixed: **0**.

Checked and found consistent:
- MSRV 1.81 APIs: `u64::div_ceil` (1.73), `Option::is_some_and` (1.70),
  `abs_diff` (1.60), `core::array::from_fn` (1.63), let-else (1.65),
  `core::error::Error` (1.81).
- Borrows: `ChannelMetrics::record` (`entries.get_mut` + `&self.edges`: disjoint
  fields), `insert_at` (`get_mut(index..=len)` then `self.len += 1` after last use).
- Derives: `ChannelEntry<B>` / `ChannelMetrics<N, B>` over `[Option<_>; N]`
  (Debug/Clone for all N); `Histogram<B>` Copy; no `Default` derive on arrays.
- Integration tests and properties use only re-exported items; non_exhaustive
  `Error` variants are constructed/matched legally from outside the crate.
- Hand recomputation: `{-50,-51}` var 25 / sd 50 / mean -5050;
  `{-60,-70,-80}` var 6667 / sd 816; survey var 267, SNR mean 4800;
  congestion 4200/4200/1800/0/400 and 3800/2200/1000; window expiry counts;
  6 GHz count 60; channel-14 overlap 520/320/0; `bucket_ms(u32::MAX)` 536_870_912.
- No input-reachable panics found (all counters saturating, indexing via `get`).

Open: none blocking. Only possible clippy-pedantic noise.

Compile confidence (estimate): **high**.

## embedded-sec-wifi-inventory

Read: `Cargo.toml`, `src/{lib,error,bssid,ssid,inventory,export,pseudonym}.rs`,
`tests/{api,properties,pseudonymize}.rs`, `examples/inventory_export.rs`,
`README.md`, `docs/{design,validation}.md`, `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`.

Definite errors fixed: **1** (licensing/notice accuracy).

| File:line | Issue | Status |
|---|---|---|
| `THIRD_PARTY_NOTICES.md:10` (old) | Stated all transitive crypto deps are "MIT OR Apache-2.0". Local registry: `subtle 2.6.1` (pulled by `digest` feature `mac`, which `hmac 0.12` enables; not listed at all) is **BSD-3-Clause**; `generic-array 0.14.7` is **MIT** only; `version_check` (build dep) missing. | Fixed: per-crate table with versions read locally and SPDX; note on notice preservation. |
| `THIRD_PARTY_NOTICES.md:5` | hmac license "UNVERIFIED". | Updated: `license`, `digest ^0.10.3` + `mac`, no default features confirmed from docs.rs `Cargo.toml.orig` 0.12.1 (license file still not inspected). |

`pseudonymize` API verification:
- `digest-0.10.7/src/mac.rs`: `Mac` has `new_from_slice(&[u8]) -> Result<Self, InvalidLength> where Self: KeyInit`,
  `update(&mut self, &[u8])`, `finalize(self) -> CtOutput<Self>`; `CtOutput::into_bytes`. Blanket
  `impl<T: Update + FixedOutput + MacMarker> Mac for T`. Matches `src/pseudonym.rs:136-141`.
- Only `Mac` is imported, so `update`/`finalize` resolve without ambiguity with `digest::Update`/`FixedOutput`.
- `hmac 0.12.1` (docs.rs `Cargo.toml.orig`): no rust-version, features `std`, `reset`, no defaults.
  `Hmac<Sha256>` is the crate's canonical usage.
- MSRV: `digest 0.10.7`, `sha2 0.10.9`, `generic-array 0.14.7` declare no rust-version;
  `typenum 1.20.1` declares 1.41; `zeroize` capped `<1.9` (1.9.1 declares 1.85). `cpufeatures 0.3.x`
  declares 1.85 but `sha2 0.10` requires `^0.2` (0.2.17 has none).

Also checked: `[None; N]` requires `Option<ApEntry>: Copy` (derived); let-else, `#[default]` on
enum (1.62); redacting `Debug` for `Bssid`, `Ssid`, `PseudonymKey`; `Pseudonymizer` derived Debug
only shows `PseudonymKey([REDACTED])`; const fns moving a `Drop` type without dropping it;
hand recomputation of eviction/tie-break/expiry/masks (`ZeroLowerBits(12)` -> `..:33:40:00`).

Open: exact resolved transitive versions until `cargo tree --features pseudonymize`; `libc` via
`cpufeatures` on hosts not reviewed; no HMAC known-answer vector (already documented).

Compile confidence (estimate): **high** without features; **medium-high** with `pseudonymize`
(upstream `hmac 0.12` source not available locally; API matches docs and local `digest`).

## embedded-sec-pcapng-stream

Read: `Cargo.toml`, `src/{lib,error,endian,time,options,nrb,blocks,parser,writer}.rs`,
`tests/{common/mod,roundtrip,streaming,malformed,properties}.rs`, `examples/summarize.rs`,
`fuzz/Cargo.toml`, `fuzz/fuzz_targets/parse_blocks.rs`, `README.md`, `docs/{design,validation}.md`,
`THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`.

Definite errors fixed: **2**.

| File:line | Issue | Status |
|---|---|---|
| `tests/properties.rs:129` (`never_panics_on_mutated_valid_blocks`) | SPB fixture `spb(e, 200, &data)` with data < 64 octets; interface 0 has snaplen 0, so data length = 200 and the "valid" block always failed with `PayloadExceedsBlock` before mutation — test did not exercise what its name claims. | Fixed: original length = `data.len()`. |
| `docs/validation.md:16-17` | `cargo +1.81 test --all-features` cannot succeed: dev-dependency proptest 1.12 declares rust-version 1.88. | Fixed: library-only `cargo +1.81 check` commands with note. |

Checked and found consistent:
- MSRV APIs: `first_chunk`, `split_first_chunk`, `split_last_chunk` (1.77), `split_at_checked` (1.80),
  `slice::fill`, `copy_within`, `checked_shr`/`checked_pow`.
- Lifetimes: body parsers `parse_*<'a>(body: &'a [u8], …, interfaces: &[InterfaceInfo], …)` tie only to
  `body`; `StreamParser::parse_next<'b>` result not tied to `&mut self`; `tests/streaming.rs` buffer
  borrow ends before `copy_within`; `Block<'buf>` vs `Block<'input>` comparison relies on covariance.
- Derive chains for `Block`/`Parsed` (`Clone, Copy, PartialEq, Eq`; manual redacting `Debug` on
  `EnhancedPacket`, `SimplePacket`, `UnknownBlock`, `Options`, `NameRecords`, iterators).
- const fn `with_limits` with `[InterfaceInfo::EMPTY; MAX_IF]`.
- proptest prelude exports `TestCaseError` and `prop::sample` (local proptest 1.12.0).
- All tests matching non_exhaustive `Block` have catch-all arms.
- Hand recomputation: SHB LE/BE and IDB known answers; EPB totals 32/36/36/36/40; malformed offsets
  (IDB length at 32..36, EPB captured length at 68, DSB secrets length at 40); full-section DSB 44 and
  custom 24; timestamps (2^32+5 ns + 2 s; 2048/1024 s; 5 ms); decimal/binary conversion edge cases.

Open: `THIRD_PARTY_NOTICES.md` does not list transitive deps of the fuzz-only `libfuzzer-sys`
(not in local registry; not verified).

Compile confidence (estimate): **high**.
