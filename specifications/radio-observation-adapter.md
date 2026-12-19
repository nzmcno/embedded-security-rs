# Specification: radio-observation-adapter (research + design note, no package)

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | HARDWARE_REQUIRED (design note only; no adapter crate authored) |
| Target | ESP32_ADAPTER |
| Status | STATIC_REVIEWED (research only) |
| Validation | NOT_RUN |
| Owner | agent-23 |
| Date checked | 2026-12-19 |

## Problem

Portable crates in this repository (`embedded-sec-wifi-inventory`,
`embedded-sec-wifi-ie-analysis`, `embedded-sec-wifi-channel-metrics`,
`embedded-sec-ble-inventory`, `embedded-sec-ble-ad-analysis`) consume *supplied*
observations. On an ESP32-S3 the observations come from the radio driver: Wi-Fi
promiscuous (sniffer) callbacks and BLE advertising reports. This ticket asks whether a
receive-only adapter can be written now.

## Non-goals

- Any transmit path. `esp_radio::wifi::sniffer::Sniffer::send_raw_frame` exists upstream
  and **must never be called** by an adapter in this project (no injection, no deauth).
- Active scanning / connection establishment for assessment purposes, channel hopping
  policies that disturb networks, BLE connections, pairing.
- Storing frame payloads: the adapter extracts metadata (addresses, RSSI, channel,
  IE region / AD bytes) and hands them to analysis crates that redact before export.

## Evidence (checked 2026-12-19; crate sources downloaded from static.crates.io and read)

| Crate | Version(s) | License | Notes |
|---|---|---|---|
| [esp-radio](https://crates.io/crates/esp-radio) ([repo](https://github.com/esp-rs/esp-hal)) | `1.0.0-rc.0` (2026-12-10, `rust-version = "1.100.0"`), `1.0.0-beta.2` (yanked), `1.0.0-beta.1`, `1.0.0-beta.0`, `0.18.0` (2026-04-16, `rust-version = "1.88.0"`) | MIT OR Apache-2.0 | Successor of `esp-wifi`. Features (rc.0): `wifi`, `ble`, `bredr`, `coex`, `csi`, `esp-now`, `sniffer = ["wifi", "__has_unstable_feature_enabled"]`, `unstable`, chip features incl. `esp32s3`. docs.rs reported a failed build for 0.18.0. |
| [esp-wifi](https://crates.io/crates/esp-wifi) | 0.15.1 (2025-10-14, last release) | MIT OR Apache-2.0 | Predecessor name; superseded by esp-radio. Do not start new work on it. |
| [esp-hal](https://crates.io/crates/esp-hal) | 1.3.0 | MIT OR Apache-2.0 | esp-radio README states it currently requires the esp-hal `unstable` feature. |
| [trouble-host](https://crates.io/crates/trouble-host) ([repo](https://github.com/embassy-rs/trouble)) | 0.8.0 | Apache-2.0 OR MIT | `#![no_std]`; depends on `bt-hci = "0.10"`. Scanning: `scan::Scanner::{scan, scan_ext}`; reports delivered through `host::EventHandler::on_adv_reports(&self, reports: bt_hci::param::LeAdvReportsIter)` / `on_ext_adv_reports`. |
| [bt-hci](https://crates.io/crates/bt-hci) | 0.11.0 latest; 0.10.1 inspected | MIT OR Apache-2.0 | `#![no_std]`; `param::LeAdvReport<'a> { event_kind: LeAdvEventKind, addr_kind: AddrKind, addr: BdAddr, data: &'a [u8], rssi: i8 }`; `LeAdvReportsIter` yields `Result<LeAdvReport, FromHciBytesError>`. |

Verified esp-radio `1.0.0-rc.0` sniffer surface (`src/wifi/sniffer.rs`, all `#[instability::unstable]`):

- `WifiController::sniffer(&self) -> Sniffer` (`#[cfg(feature = "sniffer")]`; panics if a sniffer already exists).
- `Sniffer::set_promiscuous_mode(&self, enabled: bool) -> Result<(), WifiError>`.
- `Sniffer::set_receive_cb(&mut self, cb: fn(PromiscuousPkt<'_>))` — a **plain `fn` pointer**,
  called from the driver's receive context; no closure state.
- `PromiscuousPkt<'a> { rx_cntl: RxControlInfo, frame_type: wifi_promiscuous_pkt_type_t, len: usize, data: &'a [u8] }`;
  `data` excludes the FCS and is empty for MISC frames / receive errors.
- `RxControlInfo` fields depend on a `wifi_mac_version` cfg; the version-1 layout has
  `rssi: i32`, `rate`, `sig_mode`, `mcs`, `cwb`, …, `channel: u32`,
  `secondary_channel: SecondaryChannel`, `timestamp: Instant`, `noise_floor: i32`, `sig_len`, `rx_state`.
  Which layout ESP32-S3 uses was **not** verified.
- In `0.18.0` the same names exist (`Sniffer<'d>` with a lifetime, `set_promiscuous_mode`,
  `set_receive_cb`, `PromiscuousPkt`); how a `Sniffer` is obtained there was not verified.

Verified BLE surface: `esp_radio::ble::controller::BleConnector<'d>` (unstable),
`BleConnector::new(device: BT<'d>, config: Config) -> Result<_, BleInitError>`, implements
`bt_hci::transport::Transport` and `bt_hci_transport::Transport`.

**Version skew found:** esp-radio `1.0.0-rc.0` depends on `bt-hci = "0.9.0"`
(0.18.0: `"0.8.0"`), while trouble-host 0.8.0 depends on `bt-hci = "0.10"`. Distinct
semver-incompatible `bt-hci` versions mean the `Transport`/`Controller` traits would not
unify. A working combination (likely a git revision pair) must be determined during the
hardware phase — this alone blocks writing a compiling adapter today.

## Decision

**HARDWARE_REQUIRED.** All relevant driver APIs are `unstable`, change between
pre-releases (0.18 → 1.0.0-rc.0 changed `Sniffer<'d>` to `Sniffer`), demand an MSRV of
1.88–1.100, and the BLE stack has a `bt-hci` version skew. An adapter written against
them cannot be verified in the authoring phase. No crate is created; this note defines
the contract so the adapter can be written quickly once a toolchain + board exist.

## Adapter contract (trait-free design)

The adapter is a set of **pure conversion functions** plus firmware glue. No trait is
introduced (no second implementation exists; architecture standard: traits only at real seams).

```rust,ignore
// Wi-Fi: called from the fn-pointer callback; must be short, non-blocking, no alloc.
pub struct RawWifiRx<'a> {          // portable mirror of the HAL packet, owned by the adapter crate
    pub rssi_dbm: i8,               // clamp i32 -> i8 (saturating), reject > 0 dBm as invalid
    pub noise_floor_dbm: Option<i8>,
    pub primary_channel: u8,        // reject 0 or > 14 for 2.4 GHz
    pub timestamp_us: u64,          // from RxControlInfo::timestamp; caller documents clock
    pub frame: &'a [u8],            // 802.11 MPDU without FCS; may be empty
}
pub fn wifi_rx_from_hal(pkt: &esp_radio::wifi::sniffer::PromiscuousPkt<'_>) -> Option<RawWifiRx<'_>>;
// Then portable code (existing crates) parses `frame`: management header -> BSSID,
// beacon/probe-response body -> IE region -> wifi-ie-analysis / wifi-security-profile,
// and builds `ApObservation` (wifi-inventory) / channel `Observation` (wifi-channel-metrics).

// BLE: called from trouble-host EventHandler::on_adv_reports.
pub struct RawAdvReport<'a> {
    pub addr_le: [u8; 6],           // bt-hci BdAddr raw bytes (HCI is little-endian)
    pub addr_is_random: bool,
    pub event_kind: u8,             // raw HCI code; unknown values kept
    pub rssi_dbm: Option<i8>,       // 127 = "not available" per HCI -> None
    pub data: &'a [u8],             // AD structures -> ble-ad-analysis
}
pub fn adv_from_hci(r: &bt_hci::param::LeAdvReport<'_>) -> RawAdvReport<'_>;
```

Firmware glue (private composition): because `set_receive_cb` takes a `fn` pointer, the
callback copies `RawWifiRx` metadata plus at most N header/IE bytes into a
`static` bounded channel (e.g. `embassy_sync::channel::Channel` with
`CriticalSectionRawMutex`), dropping and counting packets when full
(`embedded-sec-resource-budget` `Counter`). Analysis runs in a task, never in the callback.

Invariants: receive-only; bounded copy per frame (e.g. ≤ 256 bytes) ; drop counter
instead of blocking; identifiers redacted before export; channel/RSSI range validation
happens in the conversion function so portable crates never see impossible values.

## APIs that must be verified on hardware (checklist)

1. Exact esp-radio release + esp-hal + trouble-host + bt-hci combination that compiles for
   `xtensa-esp32s3-none-elf`, and the toolchain (`espup`) channel satisfying MSRV.
2. `WifiController::sniffer()` availability and initialisation order (station started? channel set via which API?).
3. `RxControlInfo` layout on ESP32-S3 (`wifi_mac_version`), units of `rssi`, `noise_floor`, `timestamp`.
4. Whether `PromiscuousPkt::data` for management frames contains the full MPDU header (24 bytes) and body, and the maximum length.
5. Callback execution context (ISR vs Wi-Fi task), allowed latency, stack size.
6. Promiscuous filter configuration (management-only) — API not found in the inspected sniffer module; verify whether one exists.
7. Coexistence: `coex` feature with simultaneous sniffer + BLE scanning; throughput and drop rates.
8. trouble-host scan configuration (`ScanConfig` fields: active vs passive — **passive only** for this project), duplicate filtering, extended advertising on ESP32-S3.
9. RSSI "not available" encoding in bt-hci `LeAdvReport::rssi` (HCI uses 127).
10. Power/thermal behaviour during continuous promiscuous reception.

## Threat model notes

Radio input is fully attacker-controlled. Conversion functions must not index by
length fields from the frame; all parsing stays in the portable, fuzzed crates.
Collected addresses and SSIDs are personal data; follow the security standard.

## Validation status

NOT_RUN. No build, no hardware. Version facts above come from crates.io API responses
and downloaded crate sources on 2026-12-19; negative findings (e.g. no promiscuous
filter API) are not proof of absence.
