# embedded-sec-wifi-mgmt-anomaly

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Receive-only, allocation-free detection of anomalies in supplied 802.11
management frames: deauthentication/disassociation floods, unprotected
teardown frames in PMF-required networks, evil-twin / rogue-AP indicators
against an operator allowlist, and beacon inconsistencies (TSF regression,
DS channel mismatch, beacon-interval and security changes), plus reason-code
statistics. It is a building block for a defensive wireless intrusion
detection sensor on the operator's own network (for example an ESP32-S3 in
promiscuous receive mode) and for offline analysis of authorized captures.
It never constructs or transmits frames.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (declared, not verified) |

## What it provides

- Parser (data layer): `MgmtFrame::parse` / `parse_with_fcs` / `parse_mgmt_frame`
  → `MgmtHeader` (Frame Control flags incl. ToDS/FromDS/Retry/Protected,
  Duration, Address 1–3, Sequence Control, optional HT Control) and
  `MgmtFrame::body_view` → `BodyView::{Teardown, Beacon, Encrypted, Other}`.
  `Teardown` carries the Reason Code (`None` when encrypted), the Protected bit
  and Management MIC element presence. `BeaconInfo` carries TSF, Beacon
  Interval, Capability Information, SSID, DS Parameter Set channel and an
  `RsnSummary` (MFPR/MFPC). Element walks are bounded (`ELEMENT_WALK_LIMIT`).
- Policy (caller-owned, borrowed per call): `Policy` with `KnownNetwork`s
  (SSID, allowed BSSIDs, expected `SecurityClass`, `ChannelSet`, PMF required)
  and PMF-required BSSIDs.
- Detector (analysis layer): `Detector<BSS, TX, W, RC>` / `DefaultDetector`,
  `DetectorConfig` (window, thresholds, flood key, tolerances, re-alert,
  idle timeout, reorder tolerance), `observe` / `observe_frame` →
  `ObserveReport` with up to 8 `Finding`s (`WMA-001` … `WMA-023`, see the
  crate docs), `expire`, `DetectorStats`, `ReasonStats`, `BssState`.
- Privacy: `MacAddr` has a redacting `Debug` and no `Display`; findings print
  `02:00:00:**:**:**`; networks are referenced by index; SSID bytes never
  appear in `Debug`.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | skeleton feature; no API depends on it |
| `std` | no | implies `alloc`; no API depends on it |

## Example

```rust,ignore
use embedded_sec_wifi_mgmt_anomaly::{
    ChannelSet, DefaultDetector, DetectorConfig, KnownNetwork, MacAddr, Policy, RxMeta,
    SecurityClass,
};

static LAB_APS: [MacAddr; 1] = [MacAddr::new([0x02, 0, 0, 0, 0, 0x01])];
static NETWORKS: [KnownNetwork<'static>; 1] = [KnownNetwork::new(b"lab-net", SecurityClass::Rsn)
    .with_bssids(&LAB_APS)
    .with_channels(ChannelSet::from_channels(&[1, 6, 11]))
    .with_pmf_required(true)];

let policy = Policy::new().with_networks(&NETWORKS);
let mut detector = DefaultDetector::new(DetectorConfig::new())?;

// From the receive callback (frame bytes without FCS; on ESP-IDF strip the
// 4-octet FCS that `sig_len` includes, or use `MgmtFrame::parse_with_fcs`):
let report = detector.observe(RxMeta::new(now_ms, channel, rssi_dbm), frame, &policy)?;
for finding in report.findings() {
    // Display is redacted: "WMA-002 [high] t=120 ms ch=6 rssi=-40 dBm: group-addressed teardown flood: ..."
}
detector.expire(now_ms);
```

See `examples/wids_replay.rs` (host-only, uses `println!`).

## Detection rules (summary)

| Code | Rule | Default |
|---|---|---|
| WMA-001 | ≥ threshold teardown frames per key in a sliding window | 10 in 1 000 ms, key = BSSID |
| WMA-002 | ≥ threshold group-addressed teardown frames per key in the window | 3 |
| WMA-003 | unicast teardown without Protected bit, or group teardown without Management MIC element, in a PMF-required BSS | configured or advertised MFPR |
| WMA-010/011/012/013 | allowlisted SSID: unlisted BSSID / other security class / unexpected channel / no MFPR although PMF required | allowlist |
| WMA-020 | TSF decreased by more than tolerance (possible spoofing or AP restart) | tolerance 0 µs |
| WMA-021 | DS channel differs from reception channel | tolerance 0 |
| WMA-022 / 023 | beacon interval / security class changed for a BSSID | — |

Repeats of the same finding for the same key/BSS are suppressed for
`realert_interval_ms` (default 10 s). Defaults are heuristics, not calibrated.

## Resource use (estimates, not measurements)

- `BssSlot` ≈ 64 bytes; `FloodEntry<W>` ≈ 2·(8·W + 16) + 56 bytes;
  `ReasonCount` = 12 bytes.
- `DefaultDetector` (`Detector<32, 8, 16, 16>`) ≈ 2 KiB + 2.8 KiB + 0.2 KiB ≈ 5 KiB.
- `ObserveReport` ≈ 8 × 72 bytes on the stack.
- Per frame: O(BSS + TX·W + RC + allowlist size); element walk ≤ 256
  elements. No heap, no recursion, no clock access.

## Limitations and unsupported cases

- Indicators only: every address can be forged. Keying floods by transmitter
  is evadable by address randomization (hence the BSSID default); keying by
  BSSID merges all directions of one BSS. Repeat-alert suppression is per
  flood key, so with `FloodKey::Transmitter` and randomized transmitter
  addresses every new address can alert again and the flood table keeps
  evicting entries (counted in `flood_evictions`).
- No MIC verification (no keys): a forged Management MIC element counts as
  "present". Protected unicast frames are not inspected.
- Table exhaustion: many spoofed BSSIDs/keys evict legitimate state (LRU,
  counted in `bss_evictions` / `flood_evictions`); evicted BSSs lose TSF and
  advertised-MFPR baselines.
- Known benign causes: AP reboot (TSF regression, broadcast deauth), peers
  without keys sending unprotected deauth with reason 6/7, roaming and load
  balancing, adjacent-channel reception on 2.4 GHz (DS mismatch).
- Suppression is per period: once a period of `realert_interval_ms` starts for
  a BSS, each BSS-scoped kind is reported at most once in it.
- No radiotap/PPI parsing, no control/data frames, no sequence-number or RSSI
  fingerprinting, no TSF clock-skew estimation, no SSID look-alike detection.
- Out-of-order input: clamped within `reorder_tolerance_ms`; larger backward
  jumps reset flood state and rebase BSS times. 32-bit hardware timestamps
  (ESP-IDF `rx_ctrl.timestamp`, µs, wraps after ~71.6 min) must be extended by
  the caller.
- Mesh/IBSS specifics, multi-link (802.11be) and protocol version 1 frames are
  not handled.

## Reused crates vs. new code

- Reused: none at runtime. `proptest` (dev) and `libfuzzer-sys` (fuzz).
- New: the header/body parser (minimal, receive-only; `ieee80211` 0.5.9
  requires Rust 1.87 and ships frame builders), the detector, policy and
  findings. `radiochron` 0.6.0 records deauth reason events with `alloc` but
  has no thresholds, PMF, evil-twin or beacon checks. See
  `../../specifications/wifi-mgmt-anomaly.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
