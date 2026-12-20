# reviewer-28 — independent static review (wave 6)

Date: 2026-12-19. Method: reading only. No cargo, rustc, rustfmt, tests, examples or scripts
were run; no state-changing git commands. Every "compiles" judgement is an **estimate**, not a
compilation result.

Assigned crate: `embedded-sec-wifi-mgmt-anomaly` (receive-only 802.11 management-frame WIDS).

## embedded-sec-wifi-mgmt-anomaly

Read: `Cargo.toml`, `src/{lib,error,frame,body,mac,reason,policy,config,finding,stats,detector}.rs`,
`tests/{parse,flood,pmf,evil_twin,beacon_anomaly,tables,properties}.rs`, `tests/common/mod.rs`,
`examples/wids_replay.rs`, `fuzz/Cargo.toml`, `fuzz/fuzz_targets/observe_frames.rs`, README,
`docs/{design,validation}.md`, `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`, `AGENTS.md`, `SECURITY.md`.

Definite errors fixed: **1**.

| File:line | Issue | Status |
|---|---|---|
| `src/policy.rs:214-222` | `Policy::network_for_ssid` matched an over-long (> 32 octets, invalid) frame SSID against an identical over-long `KnownNetwork::ssid`, contradicting the field doc "Longer values never match a frame". | Fixed: rejects `ssid.len() > SSID_MAX_LEN`; doc updated; unit assertion added in `network_lookup_and_pmf`; `docs/design.md`, `CHANGELOG.md` updated. |

### 1. Scope

No public API constructs, serializes, injects or transmits frames (checked `src/`, `examples/`,
`fuzz/`, README, docs). Byte-patching helpers (`patched`, `with_addr`, `with_bssid`, `with_tsf`)
exist only in `tests/common/mod.rs`. No deauthentication/containment helpers. OK.

### 2. Parsing vs IEEE 802.11 (public summaries)

- Frame Control LE: version `& 3`, type `>> 2 & 3`, subtype `>> 4 & 0xf`, ToDS 0x0100, FromDS
  0x0200, MoreFrag 0x0400, Retry 0x0800, PwrMgt 0x1000, MoreData 0x2000, Protected 0x4000,
  +HTC/Order 0x8000. OK. Version and type checked as soon as FC is read.
- Header: FC 2, Duration 2, A1/A2/A3 6 each, SeqCtl 2 (frag bits 0–3, seq 4–15) = 24; HT Control
  4 when Order set = 28. OK.
- Subtypes 0–6, 8–14 named, 7/15 `Reserved`. OK.
- Reason Code u16 LE; named codes 1–9, 14–16 match the standard numbering. OK.
- Beacon/Probe Response: TSF 8 LE, interval 2, capability 2 (ESS bit 0, IBSS bit 1, Privacy bit 4),
  then elements. OK.
- SSID 0 (> 32 flagged `invalid_length`), DS Parameter Set 3 (exactly 1 octet), RSN 48: version 2,
  group 4, pairwise count + 4n, AKM count + 4m (count × 4 via `checked_mul`, `get(len..)`), then
  capabilities; MFPR 0x0040 (bit 6), MFPC 0x0080 (bit 7); omitted trailing fields = not malformed.
  MMIE 76 presence only. Protected teardown → reason `None`. OK.
- Fixtures re-derived byte by byte: `DEAUTH` (FC 0x08c0 subtype 12 + Retry, Duration 314, SeqCtl
  0x1235 → seq 0x123 frag 5), `BEACON` in `body.rs` (TSF 0x0100_0000_0000_1000, SSID [36..45], DS
  [45..48], RSN [48..70] = 2+4+6+6+2, caps 0x00c0), all `tests/common` fixtures (TSF 0x0f4240 =
  1 000 000; MMIE 2+16 octets = BIP-CMAC-128 layout; CCMP 8+2+8; `DATA_NULL` 0x0148 = type 2
  subtype 4 ToDS; `OFF_*` constants 4/10/16/24/32/34/38/47/68), example fixtures (70/48/26 octets).
  RSN boundary table (0, 2, 6, 12, 18, 20 not malformed; caps only at 20) and element-boundary
  table (36, 45, 48) recomputed. All consistent.

### 3. Detection logic (boundary tests recomputed by hand)

- Window half-open (`now - t < window`), threshold `>=`, re-alert `>=`: `below_at_and_over_threshold`
  (5th at 400 → 5, 6th → 6), `window_rollover_is_half_open` (1000 → 4, 1001 → 5),
  `realert_suppression` (10 008 − 4 ≥ 10 000), `history_capacity_caps_reported_count` (W = 8). OK.
- Clock: clamp when `last - t <= reorder_tolerance` (`slightly_out_of_order_input_is_clamped`:
  4 reordered, at_ms 1000), otherwise reset (floods dropped, BSS times rebased, suppression
  cleared); `u64::MAX` → 0 reset without overflow. OK.
- Eviction `(last_seen, MacAddr)` minimum; tie test evicts `…0a`; `lru_index` unit test → index 2. OK.
- Expiry `now - last_seen >= idle_timeout`, does not move the clock (`expiry_boundary` 0/1/0/2). OK.
- PMF: unicast → Protected bit only; group → Protected or MMIE; sources Configured > KnownNetwork
  (allowlisted BSSID of a pmf_required network) > Advertised (latest tracked MFPR). OK.
- Evil twin: first SSID match (non-hidden), rogue BSSID only if list non-empty, security class,
  channel (DS else reception channel ≠ 0), PMF required + RSN without MFPR. OK.
- TSF: `tsf.saturating_add(tol) < prev` (100 000 tolerance not flagged, 99 999 flagged, `u64::MAX`
  saturates); interleaved test → 5 regressions, 1 alert. OK.
- Candidate capacity: ≤ 8 per beacon, ≤ 3 per teardown, matching `MAX_FINDINGS_PER_FRAME = 8`.

### 4. Compile risks

- const fn builders (`KnownNetwork::with_*`, `Policy::with_*`, `ChannelSet::from_channels/with`)
  use `mut self` field assignment and built-in array/slice indexing — no trait calls, no `&mut`,
  no drop glue; usable in `static` (all fields `Sync`; statics may reference other statics;
  `&[0; 7]`/`&[6]` promoted). No `&b"x"[..]` in any const/static initializer (only at run time).
- `[None; N]` repeat operands: `BssSlot`, `FloodEntry<W>`, `FindingKind`, `Finding` are all `Copy`.
- Disjoint borrows: `self.floods.get_mut(i)` / `self.bss.get_mut(i)` held while
  `bump(&mut self.stats.…)` — field-disjoint, accepted by NLL.
- `prop_oneof!` arms: `vec(any::<u8>(), 0..200)` and `tuple.prop_map(move |…| …)`; closure only reads
  a captured `[&'static [u8]; 8]` (Copy) → `Fn`; both `Value = Vec<u8>`. OK.
- `impl Iterator<Item = &T> + '_` returns (`Detector::bss`, `ObserveReport::findings`). OK.
- MSRV 1.81: `split_first_chunk` (1.77), `split_at_checked` (1.80), `core::error::Error` (1.81),
  let-else, `u8::abs_diff`, `#[default]`, const `Option::is_some`. OK.
- Integration tests use only public items; wildcard arms present for `#[non_exhaustive]` enums.
- No `unwrap`/`expect`/unchecked indexing in library paths; all counters saturate; loops bounded.
- Redaction: `MacAddr` Debug prints 3 octets, no Display; `BeaconInfo`, `KnownNetwork`,
  `MgmtFrame`, `Detector` Debug omit SSID/body bytes; findings print `RedactedMac`.

### Open issues (not definite errors)

- `tests/tables.rs:159` `assert_eq!(*d.stats(), Default::default())` relies on single-impl
  `PartialEq` inference; expected to compile, low risk.
- WMA-003 suppression is per flood key; with `FloodKey::Transmitter` and randomized A2 each frame
  allocates a new flood entry (no suppression, table churn). Design choice; worth a README note.
- `proptest 1.12` requires host Rust ≥ 1.88 (already documented).

Compile confidence (estimate, not a compilation result): **high**.
