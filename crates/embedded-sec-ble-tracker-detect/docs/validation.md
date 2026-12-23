# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo test --doc
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example follow
cd fuzz && cargo +nightly fuzz run classify_and_follow -- -max_total_time=600
```

## Hardware validation plan

- Feed HCI LE (Extended) Advertising Report `Data` and address fields from an
  ESP32-S3 receive-only observer into `classify` / `CorrelationKey::derive`
  using **own** test trackers only (with the owner's consent), comparing the
  reported format and state against the vendor app's state.
- Walk/drive tests with own trackers in separated state across ≥ 3 coarse
  buckets over ≥ 60 min; record detection latency vs. scan duty cycle.
- Measure `size_of::<FollowDetector<32>>()`, `size_of::<TrackerCandidate>()`
  and stack high-water mark of `classify` on `xtensa-esp32s3-none-elf`.

## Authored tests

- `src/ad.rs`: empty, two structures, zero length, overrun, Length at end, length 1, item bound.
- `src/rules.rs`: `ValueSet`, `Prefix` exact/masked/clamped, selector byte order and AD type, `StateRule::Field` incl. shift ≥ 8, fragment extraction bounds incl. `RestAtLeast` min−1/min, DULT 5/6-octet payload, format tag distinctness, built-in table sanity (10 rules), `Display`.
- `src/classify.rs`: Find My full, tiny inputs, empty tables, caller table extension and custom unknown-registered, `Debug` redaction.
- `src/fingerprint.rs`: FNV-1a-32 known answers ("", "a" with hand derivation, "foobar"), incremental hashing, address basis, salt change, salt `Debug` redaction, key formatting.
- `src/follow.rs`: presets vs. cited values, policy validation boundaries (K = 0, 8, 9; zero expiry; empty filter), `StateFilter`, bucket distinctness/bound, near-owner not counted, (key, format) identity, `Debug` redaction, severity mapping.
- `tests/classify_formats.rs`: per-format synthetic fixtures (DULT separated/near-owner/reserved bits/no payload/payload 1–5 vs. ≥ 6 octets/length 0, 1, 24, 25/UUID byte order; Find My full/short `12 02 xx xx`/other short lengths/undocumented/truncated with and without consistent Length; SmartTag all 8 state values, version, adv-type bit, length; Tile 0xFEED and 0xFEEC; FMDN UTP/normal (no state) × 20/32-octet EID × flags, undocumented lengths), negatives (iBeacon, other Apple types, Eddystone UID/TLM, company 0xFFFF, name only), precedence, framing, zero-length terminator, `Debug` redaction, key behaviour across address/EID/aging-counter changes.
- `tests/follow_rule.rs`: K−1/K buckets, T−1 min / T−1 s / T, default K∧T, presets, hold-off boundary, near-owner never alerts, not-indicated counting vs. `SEPARATED_ONLY` (explicit sightings and end to end from Tile 0xFEED/0xFEEC and FMDN 0x40 bytes), span across uncounted near-owner periods, info once per entry, rotation handling (Tile per address, Find My fragment, FMDN UTP address, FMDN 0x40 per EID), salt independence, idle expiry boundary, fresh entry after expiry, eviction order and tie-breaks, flood resistance, time regression, N = 0 and N = 1, `u64::MAX` times, `clear`, redaction.
- `tests/proptest_never_panics.rs`: arbitrary AD bytes, FMDN 0x40/0x41 state with arbitrary EID, DULT bit-0 and 6-octet fragment property, Apple type-0x12 bodies of 2..=26 octets, detector invariants under arbitrary sequences and policies, arbitrary (non-monotonic) times.
- `fuzz/fuzz_targets/classify_and_follow.rs`: classification, key derivation and detector driving on arbitrary input.
- Doc tests: crate root, `TrackerRule` builder.

Expected values come from the cited layouts (see the specification) or are
hand-derived in comments; FNV-1a vectors are the published reference values.
Inequality assertions on 32-bit keys (salt/address/fragment changes) are
deterministic for the fixed inputs but rest on a 2⁻³² non-collision
assumption that has not been verified by execution.

## Static review (independent)

Reviewer: reviewer-26. Date: 2026-12-19. Method: reading only; no cargo,
rustc, rustfmt, tests, examples, fuzzing or scripts were run. "Would
compile" statements are estimates, not compilation results.

Checked:

- Every file in `src/`, `tests/`, `examples/`, `fuzz/`, plus `Cargo.toml`,
  `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`.
- MSRV 1.81 APIs: `split_at_checked` (1.80), `split_first_chunk` (1.77),
  `is_some_and` (1.70), let-else, `core::error::Error` (1.81),
  `finish_non_exhaustive`. No let-chains or `is_none_or`.
- `BUILTIN_RULES` const builder chain: `TrackerRule::new`, `with_prefix`,
  `with_body_len`, `with_state`, `with_fragment`, `with_network_id_at`,
  `Prefix::{exact1, exact2, masked1, new}` and `ValueSet::of` are all
  `const fn`; they use only field assignment on a by-value `Copy` `self`
  (no drop glue), built-in integer shifts/comparisons, slice `len()` and
  slice indexing — no trait method calls, no `&mut`. `&[...]` in the `const`
  item initializer is lifetime-extended to `'static`.
- `[None; N]` needs `Option<Entry>: Copy` — `Entry` derives `Copy` and every
  field is `Copy`. `tracked() -> impl Iterator + '_` hides the private
  `Entry` (not nameable in the signature: allowed).
- Array-literal coercions in tests (`concat(&[&FLAGS, &vec, &[x; n]])`,
  `classify_with(adv, &[BUILTIN_RULES, &RULES])`, `&[&[]]`): the expected
  slice element type is propagated into the array literal, so each element
  is coerced (unsize / deref) to `&[u8]` / `&[TrackerRule]`.
- AD walker: Length includes the AD type octet; zero Length stops; Length
  overrunning the input stops; each item consumes ≥ 2 octets.
- Built-in rules against sources: DULT (draft-ietf-dult-accessory-protocol-01
  Table 1, §3.6, §3.8, §3.9 — 0xFCB2, body = Network ID, near-owner LSB
  1 = near owner, ≤ 22 payload octets): confirmed. Apple Find My full key
  (PoPETs 2021 Table 2, AirGuard 2022 Table 1 — 0x004C, 0x12, 25, status,
  22 key octets, key bits, hint = 27-octet body): confirmed; nearby state
  omits the second key part (AirGuard 2022 §2.2.2): confirmed. SmartTag
  (arXiv:2210.14702v2 §3.3, Fig. 3, Table 1 — FD5A for registered tags,
  20-octet body, states 1–6, privacy ID bytes 4–11 rotating every 15 min /
  24 h overmature): confirmed; section/figure/table numbers cited in the
  crate (§4.5.1, Fig. 6, Table 12) refer to the USENIX version and were not
  checked. Tile 0xFEED (SIG member UUIDs: Tile, Inc.; PoPETs 2024 §2.1.3
  static address, payload changes every 15 min, no owner-proximity
  indication): confirmed. FMDN (Google FHN spec Tables 16/17 — 0xFEAA,
  0x40 normal / 0x41 UTP, 20/32-octet EID, optional hashed flags, UTP maps
  to DULT separated, EID rotates while address fixed in UTP): confirmed.
  FMDN 0x40 ⇒ near-owner: **not documented** by the FHN spec (inference).
- Follow rule boundaries re-derived by hand for every test in
  `tests/follow_rule.rs` and `src/follow.rs` (K−1/K, T−1 min/T−1 s/T,
  hold-off 25 199 / 25 200 s, idle expiry 7 200 / 7 201 s, eviction tuples,
  flood, N = 0 / 1, `u64::MAX` times). All expected values are consistent
  with the code.
- FNV-1a-32 vectors: "" = 0x811C9DC5, "a" = 0xE40C292C (hand derivation
  rechecked), "foobar" = 0xBF9CF968.
- Scope: no advertisement construction/emission API; `TrackerCandidate`
  `Debug` prints only `fragment_len`; `Finding`/`Tracked`/`FollowDetector`
  carry/print no address, payload, fragment or bucket id; `SessionSalt`
  `Debug` redacted; no serde.

Fixes made (documentation only, no code change):

- `src/lib.rs`: crate-root intra-doc links `[`classify`]` → `[`classify()`]`
  (the name is both a private module and a re-exported function; rustdoc
  ambiguity warning).
- `src/fingerprint.rs`: module docs claimed every hashed fragment is
  ≥ 8 octets (DULT fragments can be 1 octet) and that a collision can never
  suppress an alert (merged entries share one hold-off); wording corrected.

Open issues at the time of that review (all addressed since, see
"Follow-up (followup-04)" below; the text describes the reviewed version):

1. DULT fragment (`FragmentRule::Rest { offset: 2 }`): §3.8 only requires
   payload values *that differ between accessories* to rotate with the
   address; it does not say the payload is unique per accessory. Constant
   or short (1–2 octet) payloads would merge distinct accessories of one
   vendor into one identity (key omits address and Network ID) → false
   "travelling with you" alerts in crowded places. Since DULT payload and
   address rotate together (§3.5.1, §3.8), the address basis loses nothing
   for receivers that report the real address. Recommend: no fragment for
   DULT, or a minimum fragment length (e.g. ≥ 6 octets, cf. §3.8).
2. FMDN 0x40 ⇒ `NearOwner` is not documented (the spec ties neither frame
   type to proximity; UTP is activated by the Seeker). Because `NearOwner`
   is not counted by default, a separated FMDN tag whose owner never
   activated UTP can never alert. Package rules forbid guessing a state;
   recommend `NotIndicated` (already listed under design open questions).
3. Apple short-form rule accepts any 0x12 body of 2..=26 octets as
   near-owner (uncounted); only the 0x12 0x02 form is corroborated
   (AirGuard source). A narrower rule (`exact2(0x12, 0x02)`, body 4) would
   send other lengths to `UnknownRegistered` (counted). Low confidence is
   already declared.
4. Tile also holds SIG UUID 0xFEEC (not matched); FMDN 0x41 with a 21/33
   octet body (no hashed flags) is accepted although the spec only allows
   omitting flags outside UTP — harmless (over-reports separated).
5. Follow span runs from the first to the latest *counted* sighting even
   across long uncounted (near-owner) intervals that keep the entry alive.

Estimate (not a compilation result): high confidence that the library,
unit tests, integration tests, doc tests, example and fuzz target compile
at Rust 1.81 (proptest dev-dependency needs a newer host toolchain, as
documented in the standards).

## Follow-up (followup-04)

- Date: 2026-12-23. Static authoring and reading only; nothing compiled or
  run. **Validation: NOT_RUN.**
- reviewer-26 open issues:
  1. DULT fragment: resolved. Payload is a fragment only from 6 octets
     (`FragmentRule::RestAtLeast`); shorter payloads use the address.
  2. FMDN 0x40: resolved. `NotIndicated`, `Low`; counted by default.
  3. Apple short form: resolved. Only `12 02 xx xx`; other lengths are
     `UnknownRegistered`.
  4. Tile 0xFEEC: resolved. New rule, `Low`. FMDN 0x41 without hashed flags
     is still accepted (harmless, over-reports separated).
  5. Follow span across uncounted intervals: behaviour kept, documented in
     `src/follow.rs` and pinned by a test.
- Sources read again on 2026-12-23: DULT accessory draft -01 §3.4.2, §3.5,
  §3.5.1, §3.7–§3.9; SIG `member_uuids.yaml` (0xFEEC and 0xFEED: "Tile,
  Inc."); FHN specification (UTP, frame types, ID rotation, DULT mapping);
  AirGuard 2022 §2.2; PoPETs 2024 §2.1.3 and §2.4.1.
- Still open: no cited source prints the Apple short-form length value 0x02
  (AirGuard 2022 §2.2.2 describes the state, its source code only tests
  "not 0x19"); Tile's use of 0xFEEC is undocumented; FMDN 0x40 identities
  rotate below T; DULT payloads of ≥ 6 octets may still be identical.
