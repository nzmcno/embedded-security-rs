# Report agent-28 — wifi-mgmt-anomaly

Date: 2026-12-19/20. Phase: authoring only. Nothing was compiled, run or tested. No git operations.

## Decision

| Capability | Decision | Output |
|---|---|---|
| wifi-mgmt-anomaly (P2) | CREATE `embedded-sec-wifi-mgmt-anomaly` | crate (34 files) + `specifications/wifi-mgmt-anomaly.md` + `tasks/wifi-mgmt-anomaly.md` |

## Research evidence (2026-12-19)

- crates.io API searches: deauth, deauthentication, wids, wireless intrusion, 802.11 management, ieee80211, wifi sniffer, evil twin, rogue ap, beacon frame. Sources of `ieee80211` 0.5.9, `radiochron` 0.6.0, `packet-dissector-ieee80211` 0.6.3, `libwifi` 0.5.0 downloaded from static.crates.io and read (not built):
  - `ieee80211` 0.5.9: `#![no_std]`, parser + frame builders, `rust-version = 1.87.0`, no detection.
  - `radiochron` 0.6.0: `wlan::monitor::Census` records deauth/disassoc "eviction events" in `Vec`/`BTreeMap` (alloc), unconditional serde/serde_json; no thresholds, PMF, evil-twin, TSF checks.
  - `packet-dissector-ieee80211` 0.6.3: dissector, MSRV 1.85, no `#![no_std]` in lib.rs.
  - `libwifi` 0.5.0: heap-based parser. `wifiscan`, `airgorah`: offensive tools, excluded.
- Public docs: Cisco 802.11w guide (MFPR bit 6, MFPC bit 7), Meraki MFP guide, Management MIC element ID 76 (FreeBSD commit message / Wikipedia), Schepers–Ranganathan–Vanhoef WiSec 2022 (PDF read: PMF stations discard unprotected group deauth/disassoc; unicast handling partly undefined; SA Query), Bellardo & Savage USENIX Sec 2003, Jana & Kasera MobiCom 2008/TMC 2010 (TSF clock skew), Juniper/Cisco reason-code tables, ESP-IDF sniffer docs and `esp_wifi_types_native.h` (`sig_len` includes FCS; `timestamp` 32-bit µs; `channel`; `rssi`), `esp_wifi_types_generic.h` (`WIFI_PKT_MGMT`, filter masks). URLs in the spec. GPL sources (Kismet, Wireshark) not consulted; iPXE reason-code page was seen in a search result but only vendor docs are cited.

## Design summary

- Data layer: in-house receive-only parser (FC, Duration, A1–A3, SeqCtl, HT Control when +HTC; Reason Code; Beacon/Probe Response TSF, interval, capability; SSID, DS, RSN (MFPR/MFPC), MMIE presence; bounded element walk 256). No serialization or frame construction anywhere.
- Policy: borrowed per call (`Policy`, `KnownNetwork`, `ChannelSet`), so allowlists can be `static`.
- Detector `Detector<BSS, TX, W, RC>`: exact sliding window via ring of last `W` timestamps; findings WMA-001/002/003/010/011/012/013/020/021/022/023; re-alert suppression; LRU eviction (ties → smallest address); explicit `expire`; reorder clamp / clock-reset rule; saturating stats; reason histogram.
- Privacy: `MacAddr` redacting `Debug`, no `Display`; `RedactedMac`; SSID bytes never in `Debug`; network index instead of SSID in findings.

## Static self-review (every file re-read as reviewer/compiler)

Fixed during review:
1. `MgmtHeader::len()` renamed `header_len()` (clippy `len_without_is_empty`; tests updated).
2. `MgmtFrame` derived `Debug` would print body bytes (SSID) — replaced by manual `Debug` with `body_len`.
3. Beacon unit fixture was assembled from a 69-byte array + patch; replaced by one byte-commented 70-byte array.
4. Two `Option::and_then(|i| self.field.get_mut(i))` closures replaced by direct `match` so the mutable borrow of `self.floods`/`self.bss` is visibly disjoint from `self.stats` (avoids relying on closure disjoint-capture analysis).
5. `b.ssid.and_then(|s| policy.network_for_ssid(s))` replaced by a `match` (returned reference must not be tied to a closure capture).
6. `expire` rewritten with `matches!` guards instead of `if let Some(s) = slot { *slot = None }`.
7. Example used `&CONST[..]` inside `vec![]` (temporary dropped while borrowed) — fixtures made `static`.
8. Property test asserted `expire(u64::MAX)` empties tables although timestamps may be `u64::MAX` — config now uses `idle_timeout_ms(0)`.
9. Spec/README resource numbers and API sketch synced with code (`BssState`, `bss()`, `now_ms()`).

Checked: `#![no_std]`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`; no `unwrap`/`expect`/`panic!` outside tests; only indexing in library code is `ChannelSet` (`ch / 64 ≤ 3`, loop `i < len`) — provably in bounds; all other reads via `split_first_chunk`/`split_at_checked`/`get`; arithmetic saturating/checked; no recursion; MSRV-1.81 APIs only (let-else, `split_at_checked` 1.80, `split_first_chunk` 1.77, `u8::abs_diff`, `core::error::Error`, `#[default]` on enum variant). Integration tests use only the public API; non-exhaustive enums matched with wildcard arms; no struct literals of `#[non_exhaustive]` types outside the crate. Expected values derived by hand from fixture byte comments.

## Unresolved issues / assumptions

- Nothing compiled. Highest-risk constructs: `const fn` builders with `mut self` used in `static` initializers (`KnownNetwork::with_*`, `ChannelSet::from_channels` with array-element assignment in a `while` loop) — believed valid since Rust 1.46–1.61, verify with `cargo +1.81 check`; `prop_oneof!` with a capturing `prop_map` closure; `impl Iterator + '_` returns.
- IEEE 802.11-2020 clause numbers taken from public summaries/papers, not verified against the standard text.
- PMF semantics are heuristics: unprotected teardown with reasons 6/7 is often benign (peer without keys); forged MMIEs count as present (no keys).
- HT Control handling follows the +HTC bit for all management frames; frames from non-HT PPDUs with that bit set would be mis-parsed (body shifted by 4).
- Suppression of BSS-scoped findings is per period, not per kind timestamp (documented).
- Default thresholds/tolerances are uncalibrated; DS-channel tolerance on 2.4 GHz needs ESP32-S3 measurement.
- `libfuzzer-sys` and `proptest` license files not inspected at resolved versions (UNVERIFIED).
