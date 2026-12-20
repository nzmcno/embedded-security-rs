# Design

## Problem

A defensive Wi-Fi sensor (authorized, on the operator's own network) hears
management frames and wants bounded, allocation-free detection of teardown
floods, unprotected teardown in PMF networks, evil twins against an allowlist,
and beacon inconsistencies, with redacted output. Full specification:
`../../specifications/wifi-mgmt-anomaly.md`.

## Non-goals

Transmission of any kind (no deauthentication, injection, containment), MIC
verification, radiotap parsing, control/data frames, fingerprinting (sequence
numbers, RSSI, TSF clock skew), SSID look-alikes, persistence.

## Evidence of gap (links, date checked)

Checked 2026-12-19 (crates.io API queries: deauth, deauthentication, wids,
wireless intrusion, 802.11 management, ieee80211, wifi sniffer, evil twin,
rogue ap, beacon frame). Negative results are not proof of absence.

- `ieee80211` 0.5.9 — https://github.com/Frostie314159/ieee80211-rs — no_std
  parser and frame builder; `rust-version = 1.87.0`; no detection.
- `radiochron` 0.6.0 — https://github.com/sergii-ziborov/radiochron
  (`src/wlan/monitor/census.rs`) — alloc `BTreeMap`/`Vec` census of deauth
  "eviction events"; no thresholds, PMF, evil-twin, TSF checks.
- `packet-dissector-ieee80211` 0.6.3 — https://github.com/higebu/packet-dissector — dissector, MSRV 1.85, no `#![no_std]` found.
- `libwifi` 0.5.0 — https://github.com/nukesor/libwifi — heap-based parser.
- `wifiscan` 0.4.0, `airgorah` 0.9.0 — offensive tools (deauth sending); out of scope.

Public references (paraphrased, not copied):

- IEEE Std 802.11-2020 — https://standards.ieee.org/ieee/802.11/7028/ (clauses listed in `THIRD_PARTY_NOTICES.md`).
- Cisco 802.11w guide (MFPR bit 6, MFPC bit 7; protected frame types) — https://www.cisco.com/c/en/us/support/docs/wireless-mobility/wireless-lan-wlan/212576-configure-802-11w-management-frame-prote.html
- Meraki MFP guide — https://documentation.meraki.com/Wireless/Design_and_Configure/Architecture_and_Best_Practices/802.11w_Management_Frame_Protection_MFP
- Management MIC element ID 76 — https://lists.freebsd.org/archives/dev-commits-src-all/2024-September/045447.html , https://en.wikipedia.org/wiki/IEEE_802.11w-2009
- Schepers, Ranganathan, Vanhoef, "On the Robustness of Wi-Fi Deauthentication Countermeasures", WiSec 2022 — https://doi.org/10.1145/3507657.3528548 (stations discard unprotected group deauth/disassoc when MFP is required; unicast handling partly undefined in the standard; SA Query, clause 11.13).
- Bellardo & Savage, USENIX Security 2003 — https://www.usenix.org/legacy/events/sec03/tech/full_papers/bellardo/bellardo_html/index.html
- Jana & Kasera, clock-skew fake-AP detection — https://doi.org/10.1145/1409944.1409958
- Reason codes — https://www.juniper.net/documentation/us/en/software/mist/mist-wireless/topics/ref/mist-wifi-error-codes.html , https://www.cisco.com/assets/sol/sb/WAP371_Emulators/WAP371_Emulator_v1-0-1-3/help/Apx_ReasonCodes2.html
- ESP-IDF sniffer mode and `wifi_pkt_rx_ctrl_t` (`sig_len` includes FCS; `timestamp` µs, 32-bit; `channel`; `rssi` dBm) — https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-guides/wifi-driver/wifi-modes.html , https://raw.githubusercontent.com/espressif/esp-idf/master/components/esp_wifi/include/local/esp_wifi_types_native.h

## Public API

Three layers, no traits:

1. Data: `MgmtFrame`, `MgmtHeader`, `FrameControl`, `MgmtSubtype`,
   `BodyView`, `Teardown`, `BeaconInfo`, `RsnSummary`, `ElementWalk`,
   `ReasonCode`, `MacAddr`, `ParseError`/`Field`.
2. Policy: `Policy`, `KnownNetwork`, `ChannelSet`, `SecurityClass`,
   `DetectorConfig`, `FloodKey`.
3. Analysis: `Detector<BSS, TX, W, RC>`, `RxMeta`, `ObserveReport`,
   `Finding`/`FindingKind`/`Severity`, `DetectorStats`, `ReasonStats`,
   `BssState`.

The policy is borrowed per call so allowlists can be `static` and the
detector has no lifetime parameter.

Why an in-house parser: `ieee80211` declares Rust 1.87 (above the 1.81 floor)
and exposes frame construction; the analysis needs ~10 fields, so a small,
independently written, receive-only parser is cheaper and keeps the package
free of transmit-capable APIs.

## Input/output formats

See the module docs of `frame.rs` and `body.rs` for byte offsets. Inputs are
MAC frames starting at Frame Control (no radiotap). Findings are typed values;
`Display` is a single redacted line `WMA-0xx [severity] t=… ms ch=… rssi=… dBm: …`.

## Detection rules

- Flood (WMA-001/002): per key (BSSID = A3 by default, or transmitter = A2) a
  ring of the last `W` teardown timestamps; a frame at `t` is in the window at
  `now` iff `now - t < flood_window_ms`; fire when the count `>=` threshold.
  Group-addressed frames (A1 I/G bit) feed a second ring.
- Unprotected teardown (WMA-003): unicast → Protected bit clear; group →
  Protected bit clear and no Management MIC element. The BSS (A3) is
  PMF-required if listed in `Policy::pmf_required_bssids`, allowlisted under a
  `KnownNetwork` with `pmf_required`, or its latest tracked beacon advertised
  MFPR. Rationale: PMF stations discard such frames (WiSec 2022 analysis of
  802.11-2020 12.6.19), so they indicate spoofing or a peer without keys (often
  reason 6/7 — the reason is included for triage).
- Evil twin (WMA-010..013): first `KnownNetwork` with an equal, non-hidden
  SSID of at most 32 octets; BSSID not allowlisted (skipped if the list is empty), security class
  differs, channel (DS, else reception channel if non-zero) outside a
  non-empty `ChannelSet`, PMF required but RSN without MFPR.
- Beacon anomalies (WMA-020..023), per BSSID after the first sighting:
  `tsf + tolerance < previous_tsf` (saturating), DS channel vs reception
  channel (`abs_diff > tolerance`, reception channel 0 = unknown), beacon
  interval change, security class change. Probe responses are treated like
  beacons.

## Invariants

- No panic on any input: `split_first_chunk`, `split_at_checked`, `get`,
  checked/saturating arithmetic; loops bounded by input length,
  `ELEMENT_WALK_LIMIT`, table capacities and policy slice lengths.
- Tables never exceed `BSS` / `TX` / `RC` entries; rings never exceed `W`.
- Detector time is monotonic: older input within `reorder_tolerance_ms` is
  clamped; beyond it, a clock reset clears flood state, rebases BSS
  `first_seen`/`last_seen` to the new time and clears suppression (TSF,
  interval and security baselines are kept, being AP-side values).
- Eviction: least recently seen, ties → smallest address. Expiry:
  `now - last_seen >= idle_timeout_ms`, using the caller's `now` without
  moving the detector clock.
- Suppression: flood/unprotected findings once per `realert_interval_ms` per
  key; BSS-scoped findings once per kind per suppression period of a BSS.
- Parse errors do not change state or the clock (only counters).
- `ObserveReport` holds ≤ 8 findings (`dropped()` counts more; current rules
  produce at most 3 per teardown and 8 per beacon).

## Resource limits (estimates)

`BssSlot` ≈ 64 B, `FloodEntry<W>` ≈ 2·(8·W + 16) + 56 B, `ReasonCount` 12 B.
`DefaultDetector` ≈ 5 KiB. `ObserveReport` ≈ 600 B (stack). Not measured.

## Error model

`ParseError::{Truncated{field}, UnsupportedProtocolVersion, NotManagement}`;
`ConfigError::{ZeroWindow, ZeroThreshold, ThresholdExceedsCapacity}`. Both
`#[non_exhaustive]`, `Copy`, `Display`, `core::error::Error`. Unknown subtypes
→ `MgmtSubtype::Reserved`, unknown reason codes → `ReasonCode::Other`.
Element-level problems are flags (`ElementWalk`, `RsnSummary::malformed`).

## Dependencies and features

None at runtime. `alloc`/`std` are skeleton features. Dev: `proptest`. Fuzz:
`libfuzzer-sys` in `fuzz/` (own `[workspace]`).

## Threat model

Inputs are attacker-controlled radio frames; addresses are forgeable, so
findings are indicators. Table-exhaustion attacks evict state (counted).
Forged Management MIC elements are counted as present (no keys). Output is
redacted to limit personal-data leakage; full addresses only via
`MacAddr::octets()`.

## Open questions

- Pin allowlisted BSSIDs against eviction?
- Per-kind suppression timestamps instead of per-BSS periods (costs 64 B per BSS).
- Default DS-channel tolerance for 2.4 GHz should be measured on ESP32-S3.
- TSF clock-skew and sequence-number analysis as optional extensions.
