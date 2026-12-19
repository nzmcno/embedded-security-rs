# Report agent-03

Date: 2026-12-19. Phase: authoring only. Nothing was compiled, run or tested.
Validation: NOT_RUN for every package.

## Capabilities

| Capability | Decision | Package | Status |
|---|---|---|---|
| ble-ad-analysis | CREATE | crates/embedded-sec-ble-ad-analysis | STATIC_REVIEWED |
| ble-inventory | CREATE | crates/embedded-sec-ble-inventory | STATIC_REVIEWED |
| ble-gatt-audit | CREATE | crates/embedded-sec-ble-gatt-audit | STATIC_REVIEWED |

Specifications: `specifications/ble-{ad-analysis,inventory,gatt-audit}.md`.
Tasks: `tasks/ble-{ad-analysis,inventory,gatt-audit}.md`.

## Research summary (2026-12-19)

- `trouble-host` 0.8.0 (Apache-2.0 OR MIT, no_std): `AdStructure` with 13 variants, `decode()`/`encode_slice()`; no validation findings or beacon classification.
- `bt-hci` 0.11.0 (MIT OR Apache-2.0, no_std): HCI types; no AD analysis in root docs.
- `bluetooth-adv` 0.2.0 (MIT): broad AD + beacon decoding into `Vec`/`String` aggregate; one `malformed` marker; deps aes/ccm/md-5; default serde.
- `bleps` (git, MIT OR Apache-2.0, no_std/no_alloc): toy peripheral stack.
- `btleplug` 0.13.6: desktop host library.
- `radiochron` 0.6.0: BLE history engine behind a feature not in the default docs.rs build; could not be verified.
- `ble-doctor` 0.3.3: host CLI, "is not a library".
- No no_std bounded observation table or GATT policy audit library found. Negative results are not proof of absence.

## Static self-review findings (fixed)

1. `embedded-sec-ble-inventory` `Inventory::observe`: `victim.and_then(|i| self.slots.get_mut(i))` would fail borrow checking (a closure returning a reborrow of a mutably captured field). Replaced with an explicit `match`.
2. `Inventory::least_recent`: the filter closure passed `&&Entry` to `impl Fn(&Entry)`; changed to `pred(*e)` so it does not rely on argument coercion through a generic closure call.
3. `embedded-sec-ble-ad-analysis` `AddressList::iter(&self) -> impl Iterator + 'a`: the opaque type could capture the elided `&self` lifetime (E0700 risk in edition 2021). Changed to take `self` by value (`AddressList` is `Copy`).
4. `AdIter` had no `Debug` impl; added a manual one that prints the payload length, not its octets.
5. Removed an over-engineered `is_eddystone` helper (and the import it needed) from `analysis.rs`; the test now uses `matches!`.
6. Fixed a doc comment in `Policy::is_sensitive` that referred to a parameter that does not exist.

## Review checklist (manual, not compiler-verified)

- Crate roots: `#![no_std]`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, `extern crate std` only under `cfg(any(test, feature = "std"))`.
- MSRV 1.81 features used: `split_first_chunk`/`first_chunk` (1.77), `split_at_checked` (1.80), inline `const { None }` array repeat (1.79), `core::error::Error` (1.81), let-else. No let-chains, `is_none_or` or precise capturing.
- Input-derived offsets: only `get`, `split_first`, `split_first_chunk`, `split_at_checked`, `first_chunk` and `chunks_exact`. Constant indices appear only on fixed-size arrays (`&[u8; N]`).
- Counters use saturating arithmetic. Loops are bounded by input length or `N`.
- `Debug` redaction: AD names, addresses and opaque payloads (ad-analysis), `BdAddr`, `Name` and `Observation` (inventory). GATT UUIDs are not personal data, so `Debug` is derived there.
- Every public item has a doc comment. Enums are `#[non_exhaustive]` where they may grow. Code points without a named variant map to `Unknown(u8)`, `Reserved(u8)` or `Raw`.
- Doc-test examples in each `lib.rs` and README were checked by hand against the implemented semantics.

## Unresolved issues and assumptions

- Spec section numbers were cited from memory and paraphrased, without opening the Core/CSS PDFs: Core Vol 3 Part C §11, Vol 6 Part B §1.3 and §2.3.1, Vol 3 Part G §3.3.1.1, Vol 3 Part H §2.3.4, Vol 3 Part B §2.5.1, CSS Part A §1.x. A reviewer should check them.
- The extended-advertising limit of 1650 is taken from the HCI LE Read Maximum Advertising Data Length range. No exact section number is cited.
- iBeacon layout: Apple's Proximity Beacon Specification is distributed under Apple terms; only the widely documented field layout is used.
- Eddystone-UID without the 2 RFU octets (18-octet frame) is accepted with `rfu_present: false`.
- The duplicate check covers Flags only. CSS "shall not appear more than once" wording for other types was not verified, so no findings are emitted for those types.
- GATT audit assumes notify/indicate delivery is governed by the `read` requirement, and treats authentication as implying encryption.
- `AddressType::from_hci` collapses identity address types 0x02/0x03 into Public/Random, so the information that the controller resolved the address is lost.
- `libfuzzer-sys` license was not inspected at an exact version (marked UNVERIFIED).
- RAM figures in the READMEs are estimates, not measurements.
