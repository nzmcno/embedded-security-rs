# reviewer-26 — independent static review (wave 6)

Date: 2026-12-19. Method: reading only. No cargo, rustc, rustfmt, tests,
examples, fuzzing or scripts were run; no state-changing git commands.
Every "compiles" judgement below is an **estimate**, not a compilation result.
Cited sources were fetched (DULT draft text, Google FHN page, SIG member UUID
list, and PDFs of arXiv:2103.02282, arXiv:2202.11813, arXiv:2210.14702v2 and
PoPETs 2024-0082, converted to text locally for reading).

Assigned crate: `embedded-sec-ble-tracker-detect`.

## embedded-sec-ble-tracker-detect

Read: `Cargo.toml`, `src/{lib,ad,rules,classify,fingerprint,follow,error}.rs`,
`tests/{classify_formats,follow_rule,proptest_never_panics}.rs`,
`examples/follow.rs`, `fuzz/Cargo.toml`, `fuzz/fuzz_targets/classify_and_follow.rs`,
`README.md`, `docs/{design,validation}.md`, `THIRD_PARTY_NOTICES.md`,
`CHANGELOG.md`, `AGENTS.md`, `SECURITY.md`, plus `specifications/ble-tracker-detect.md`.

Definite compile errors found: **0**. Documentation fixes: **2** (below).

### Fixes

| File:line | Issue | Fix |
|---|---|---|
| `src/lib.rs:16` | `[`classify`]` intra-doc link is ambiguous: private module `classify` and re-exported fn `classify` (rustdoc warning) | `[`classify()`]` / `[`classify_with()`]` |
| `src/fingerprint.rs:11-17` | Docs claimed hashed fragments are ≥ 8 octets (DULT fragment can be 1 octet) and that a collision can never suppress an alert (merged entries share one hold-off) | Wording corrected |

`CHANGELOG.md` and `docs/validation.md` (new "Static review (independent)"
section) updated.

### Compile-risk items checked (author-flagged)

- `BUILTIN_RULES` const chain (`src/rules.rs:529-610`): every fn is `const fn`;
  bodies use only by-value `Copy` `self` field assignment (no drop glue),
  built-in integer ops (`u16 << u8` is a built-in shift), slice `len()` and
  indexing, `u16::to_le_bytes`. No trait calls, no `&mut`. `&[...]` in a
  `const` initializer is extended to `'static`. OK.
- Array-literal coercions (`concat(&[&FLAGS, &vec, &[x; n]])`,
  `&[BUILTIN_RULES, &RULES]`, `&[&[]]`, `&[]`): expected element type flows
  into the literal; elements coerce. OK.
- `tracked() -> impl Iterator<Item = Tracked> + '_` (`src/follow.rs:579`):
  hidden type names private `Entry`; allowed. OK.
- `[None; N]` with `Option<Entry>: Copy` (all fields `Copy`). OK.
- MSRV: `split_at_checked` 1.80, `split_first_chunk` 1.77, `is_some_and` 1.70,
  `core::error::Error` 1.81. proptest 1.12 macros: trailing comma in
  `proptest!` params accepted; `prop_assert_eq!` moves operands (operands are
  `Copy`); `proptest::option` available with `std`. OK.

### Format table vs sources

| Rule | Source check | Result |
|---|---|---|
| DULT 0xFCB2, body 2..=24, LSB of body[1] 1 = near-owner | draft-ietf-dult-accessory-protocol-01 Table 1, §3.6, §3.9 | Confirmed |
| Apple 0x004C / 0x12 / 0x19, 27-octet body, fragment body[3..26] | PoPETs 2021 Table 2; AirGuard 2022 Table 1 | Confirmed |
| Apple short form ⇒ near-owner | AirGuard 2022 §2.2.2 (nearby state omits second key part) | Confirmed in substance; length range 2..=26 broader than corroborated (open 3) |
| SmartTag 0xFD5A, 20 octets, states 1–3/4–6, privacy ID bytes 4–11 | arXiv:2210.14702v2 §3.3, Fig. 3, Table 1 | Confirmed; crate's §4.5.1/Fig. 6/Table 12 numbering (USENIX version) **not checked** |
| Tile 0xFEED, no state, address basis | SIG member UUIDs (Tile, Inc.); PoPETs 2024 §2.1.3 | Confirmed |
| FMDN 0xFEAA 0x41, 20/32 EID, ±flags ⇒ separated, address basis | Google FHN spec Tables 16/17, UTP section | Confirmed |
| FMDN 0x40 ⇒ near-owner, EID fragment | Google FHN spec | Layout/rotation confirmed; **state not documented** (open 2) |
| Follow defaults K=3/T=60, 5/120, 2/30, 150 m; 7 h hold-off | PoPETs 2024 §2.4.1; AirGuard 2022 §4.1.2 (4) | Confirmed |

AD walker (`src/ad.rs`): Length includes type; zero Length stops; overrun
stops; ≥ 2 octets per item. Undocumented layouts fall to `UnknownRegistered`
(`NotIndicated`, `Low`, no fragment); non-marker Apple/Eddystone frames → `None`.

### Follow rule

All boundary tests re-derived by hand (K−1/K; T−1 min, T−1 s, T inclusive;
hold-off 25 199 vs 25 200 s; idle 7 200 kept / 7 201 expired; eviction
tuples (buckets, last_seen, slot); flood with 100 identities; N = 0, N = 1;
`u64::MAX − 3600` → `u64::MAX`; time regression leaves state unchanged).
All consistent with `src/follow.rs`.

### Scope / safety

No advertisement construction, emission, emulation or cloning API (rules only
match). No API returns addresses, payload bytes or fragments (`fragment()` is
`pub(crate)`); `TrackerCandidate` `Debug` prints `fragment_len` only;
`Finding`, `Tracked`, `Outcome` and `FollowDetector` `Debug` carry no bucket
ids or addresses; `SessionSalt` `Debug` redacted; no serde. Keys are salted
per session; `src/fingerprint.rs` and README state FNV-1a is non-cryptographic.

### Open issues

1. `src/rules.rs:544` DULT `FragmentRule::Rest { offset: 2 }`: §3.8 requires
   rotation only of payload values that differ between accessories; it does
   not make the payload unique. Constant/short payloads merge distinct
   accessories (key omits address and Network ID) → false "following" alerts.
   Address basis loses nothing for DULT (payload and address rotate
   together). Recommend dropping the fragment or requiring ≥ 6 octets.
2. `src/rules.rs:600-609` FMDN 0x40 ⇒ `NearOwner` is an undocumented state
   inference; `NearOwner` is uncounted by default, so a separated FMDN tag
   without UTP never alerts. Recommend `NotIndicated` (spec update needed).
3. `src/rules.rs:559-562` Apple short form accepts body 2..=26; only
   `12 02 …` (body 4) is corroborated.
4. Tile's second UUID 0xFEEC not matched; FMDN 0x41 without hashed flags
   accepted (spec only allows omission outside UTP) — harmless.
5. Follow span counts across long uncounted intervals that keep an entry alive.

Confidence that the crate compiles at 1.81 (estimate, not a result): **high**.
