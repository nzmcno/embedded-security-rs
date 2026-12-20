# Specification: embedded-sec-wifi-mgmt-anomaly

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-28 |
| Date checked | 2026-12-19 |

## Problem

A defender running an authorized wireless survey or a small wireless intrusion
detection sensor (for example an ESP32-S3 in promiscuous receive mode on the
operator's own network) receives 802.11 management frames plus receive
metadata (timestamp, channel, RSSI). The operator wants a bounded,
allocation-free detector that flags:

1. Deauthentication / Disassociation floods per transmitter or per BSSID, and
   floods of group-addressed (broadcast) deauthentication.
2. Unprotected Deauthentication / Disassociation frames toward or from a BSS
   that requires Protected Management Frames (PMF, IEEE 802.11w), as declared by
   the caller or as advertised (RSN Capabilities MFPR bit) in that BSS's own
   beacons. With PMF required, stations are expected to discard such frames
   (see evidence), so their presence is a spoofing indicator or a sign of a
   peer that lost its keys.
3. Evil-twin / rogue AP indicators: an SSID from a caller allowlist seen from a
   BSSID not on that network's allowlist, with a different security class
   (open / privacy-without-RSN / RSN), on a channel outside the expected set,
   or without the MFPR bit when the network is declared PMF-required.
4. Beacon anomalies per BSSID: TSF timestamp moving backwards beyond a
   tolerance (labelled "possible BSSID spoofing or AP restart"), DS Parameter
   Set channel differing from the reception channel, beacon interval changes,
   and security class changes.
5. Reason-code statistics (bounded histogram).

## Non-goals

- Any transmission: no frame construction, no deauthentication, injection,
  jamming, containment or "active defence". Receive-only analysis of supplied
  bytes. Tests build frames as plain byte arrays.
- No cryptographic verification: the BIP MIC (Management MIC element) and the
  CCMP MIC cannot be checked without keys; the detector only records presence.
- No radio control or channel hopping (see `specifications/radio-observation-adapter.md`).
- No radiotap/PPI parsing: the caller supplies the MAC frame (FCS stripped, or
  use `MgmtFrame::parse_with_fcs`).
- No control/data frame analysis, no client probe tracking, no sequence-number
  or RSSI fingerprinting, no TSF clock-skew fingerprinting (see open questions).
- No SSID look-alike/homoglyph detection; allowlist matching is exact.
- No persistence or export format.

## Evidence of gap

Checked 2026-12-19. Negative search results are not proof of absence.

crates.io API queries (`https://crates.io/api/v1/crates?q=<q>`): `deauth`,
`deauthentication`, `wids`, `wireless intrusion`, `802.11 management`,
`ieee80211`, `wifi sniffer`, `evil twin`, `rogue ap`, `beacon frame`. Sources
of the main candidates were downloaded from static.crates.io and read (not
built).

| Crate | Version | URL | License | no_std | Relevant content | Missing |
|---|---|---|---|---|---|---|
| `ieee80211` | 0.5.9 | https://github.com/Frostie314159/ieee80211-rs | MIT OR Apache-2.0 | yes (`#![no_std]` in `src/lib.rs`) | Typed parse/serialize of 802.11 frames incl. deauth body and reason codes | Parser + frame *builder* only; no detection state; `rust-version = "1.87.0"` exceeds the 1.81 MSRV |
| `radiochron` | 0.6.0 | https://github.com/sergii-ziborov/radiochron (`src/wlan/monitor/census.rs`) | MIT OR Apache-2.0 | `no_std` + `alloc` only; unconditional `serde`/`serde_json` (alloc) | Monitor-mode census: retry rate, list of deauth/disassoc "eviction events" with reason strings (`BTreeMap`, `Vec`) | No flood thresholds/sliding windows, no PMF check, no evil-twin allowlist, no TSF/beacon anomalies, heap-based |
| `packet-dissector-ieee80211` | 0.6.3 | https://github.com/higebu/packet-dissector | MIT OR Apache-2.0 | no `#![no_std]` found in `src/lib.rs` | Dissector of 802.11 headers, fixed fields and elements | Dissector only; MSRV 1.85; no detection |
| `libwifi` | 0.5.0 | https://github.com/nukesor/libwifi | MIT OR Apache-2.0 | no (`Vec`/`String` throughout, no `no_std`) | 802.11 frame parsing | No detection; heap |
| `wifiscan` | 0.4.0 | https://crates.io/crates/wifiscan | MIT | no | TUI with monitor mode, "handshake capture, deauth, and evil twin" | Offensive tool; out of scope; not considered |
| `airgorah` / `airgorah-agent` | 0.9.0 | https://crates.io/crates/airgorah | not reviewed | no | Wi-Fi auditing GUI incl. deauth *sending* | Offensive/host-only; not considered |

Decision: **CREATE** a self-contained `no_std` package with a minimal in-house
management-header parser (documented reason: `ieee80211` needs Rust 1.87 and
also ships frame-construction APIs that this receive-only package must not
expose), bounded detector tables and typed findings.

### Specification and literature evidence (consulted, cited, not copied)

- IEEE Std 802.11-2020 (paraphrased, clause numbers from public summaries):
  9.2.4.1 Frame Control field (protocol version bits 0–1, type bits 2–3,
  subtype bits 4–7, then To DS, From DS, More Fragments, Retry, Power
  Management, More Data, Protected Frame, +HTC/Order); 9.3.3 management frame
  format (24-octet header; HT Control present when +HTC is set);
  9.3.3.3 Beacon body (Timestamp 8, Beacon Interval 2, Capability Information 2,
  then elements); 9.4.1.7 Reason Code; 9.4.2.2 SSID; 9.4.2.4 DS Parameter Set;
  9.4.2.24 RSNE (RSN Capabilities bit 6 MFPR, bit 7 MFPC); 9.4.2.55 Management
  MIC element (ID 76); 12.6.19 protection of robust management frames;
  11.13 SA Query procedures. https://standards.ieee.org/ieee/802.11/7028/
- MFPR = RSN Capabilities bit 6, MFPC = bit 7; deauth/disassoc are protected:
  Cisco, "Configure 802.11w Management Frame Protection",
  https://www.cisco.com/c/en/us/support/docs/wireless-mobility/wireless-lan-wlan/212576-configure-802-11w-management-frame-prote.html
- Meraki, "802.11w Management Frame Protection MFP" (Required sets the MFP
  Required flag in beacons/probe responses),
  https://documentation.meraki.com/Wireless/Design_and_Configure/Architecture_and_Best_Practices/802.11w_Management_Frame_Protection_MFP
- Management MIC element ID 76 (0x4C): FreeBSD net80211 commit referencing
  802.11-2016 Table 9-77, https://lists.freebsd.org/archives/dev-commits-src-all/2024-September/045447.html
  (read only for the numeric value; no code taken), and
  https://en.wikipedia.org/wiki/IEEE_802.11w-2009
- Unprotected deauth/disassoc handling with MFP, including that group-addressed
  deauth/disassoc frames are discarded when MFP is required and the frame is
  not protected, and that the standard leaves some unicast cases undefined or
  contradictory (SA Query vs discard): D. Schepers, A. Ranganathan,
  M. Vanhoef, "On the Robustness of Wi-Fi Deauthentication Countermeasures",
  ACM WiSec 2022, https://doi.org/10.1145/3507657.3528548 (PDF:
  https://lirias.kuleuven.be/retrieve/667987).
- Deauthentication/disassociation DoS and the lack of identity verification for
  management frames: J. Bellardo, S. Savage, "802.11 Denial-of-Service
  Attacks: Real Vulnerabilities and Practical Solutions", USENIX Security 2003,
  https://www.usenix.org/legacy/events/sec03/tech/full_papers/bellardo/bellardo_html/index.html
- Fake-AP detection via TSF/beacon timestamps (clock skew): S. Jana,
  S. K. Kasera, "On Fast and Accurate Detection of Unauthorized Wireless Access
  Points Using Clock Skews", MobiCom 2008 / IEEE TMC 9(3) 2010,
  https://doi.org/10.1145/1409944.1409958 and
  https://collections.lib.utah.edu/details?id=193546. This package implements
  only the much simpler TSF *regression* check, not skew estimation.
- Reason code numbering (1 unspecified … 7 class-3 frame from non-associated
  STA, 8 leaving BSS, 9 not authenticated, 14 MIC failure, 15 4-way handshake
  timeout, 16 group key handshake timeout): Juniper Mist reason-code reference,
  https://www.juniper.net/documentation/us/en/software/mist/mist-wireless/topics/ref/mist-wifi-error-codes.html
  and Cisco WAP371 reason codes,
  https://www.cisco.com/assets/sol/sb/WAP371_Emulators/WAP371_Emulator_v1-0-1-3/help/Apx_ReasonCodes2.html
- What ESP32-S3 delivers in promiscuous mode: ESP-IDF "Wi-Fi Sniffer Mode"
  (management, data, control (with filter), CRC-error and MIMO frames; MIMO
  only reports length),
  https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-guides/wifi-driver/wifi-modes.html ;
  `esp_wifi_types_native.h` (`rx_ctrl.rssi` dBm, `channel` 4-bit primary
  channel, `timestamp` 32-bit microseconds — wraps after ~71.6 min, precise
  only without modem/light sleep, `sig_len` *includes* the FCS),
  https://raw.githubusercontent.com/espressif/esp-idf/master/components/esp_wifi/include/local/esp_wifi_types_native.h ;
  `esp_wifi_types_generic.h` (`WIFI_PKT_MGMT`, `WIFI_PROMIS_FILTER_MASK_MGMT`),
  https://raw.githubusercontent.com/espressif/esp-idf/master/components/esp_wifi/include/esp_wifi_types_generic.h ;
  PMF config `pmf_cfg.required`,
  https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/network/esp_wifi.html .
  The `esp-radio` `PromiscuousPkt::data` excludes the FCS per
  `specifications/radio-observation-adapter.md`.

GPL tools (Kismet, Wireshark) were not consulted.

## Public API (sketch)

```rust,ignore
// Identifiers
pub struct MacAddr([u8; 6]);            // redacting Debug; no Display
impl MacAddr { new, from_slice, octets, is_group, is_broadcast,
               is_locally_administered, redacted() -> RedactedMac, BROADCAST }
pub struct RedactedMac;                 // Display "02:00:00:**:**:**"

// Parsing (data layer)
pub struct FrameControl(u16);           // protocol_version, frame_type, subtype, to_ds, from_ds,
                                        // more_fragments, retry, power_management, more_data,
                                        // protected, order
pub enum MgmtSubtype { AssociationRequest, ..., Beacon, Disassociation, Deauthentication, ..., Reserved(u8) }
pub struct MgmtHeader { frame_control, duration, addr1, addr2, addr3, sequence_control, ht_control }
pub struct MgmtFrame<'a> { header, body: &'a [u8] }
impl MgmtFrame<'a> { parse(&'a [u8]) -> Result<Self, ParseError>; parse_with_fcs(..);
                     header(); body(); subtype(); body_view() -> Result<BodyView<'a>, ParseError> }
pub fn parse_mgmt_frame(bytes) -> Result<MgmtFrame<'_>, ParseError>;
pub enum BodyView<'a> { Teardown(Teardown), Beacon(BeaconInfo<'a>), Encrypted { len }, Other }
pub struct Teardown { kind: TeardownKind, reason: Option<ReasonCode>, has_mmie: bool, protected: bool }
pub struct BeaconInfo<'a> { kind, tsf, beacon_interval, capability, ssid: Option<&'a [u8]>,
                            ds_channel: Option<u8>, rsn: Option<RsnSummary>, elements: ElementWalk }
pub struct RsnSummary { version: Option<u16>, capabilities: Option<u16> } // mfpr(), mfpc()
pub enum SecurityClass { Open, PrivacyWithoutRsn, Rsn }
pub enum ReasonCode { Unspecified, ..., Other(u16) }

// Policy (caller-owned, borrowed per call)
pub struct ChannelSet { .. }            // 256-bit set; empty = any channel
pub struct KnownNetwork<'a> { ssid: &'a [u8], bssids: &'a [MacAddr], security: SecurityClass,
                              channels: ChannelSet, pmf_required: bool }
pub struct Policy<'a> { networks: &'a [KnownNetwork<'a>], pmf_required_bssids: &'a [MacAddr] }

// Detector (analysis layer)
pub struct DetectorConfig { flood_window_ms, flood_threshold, group_flood_threshold, flood_key,
                            tsf_tolerance_us, ds_channel_tolerance, realert_interval_ms,
                            idle_timeout_ms, reorder_tolerance_ms }
pub struct RxMeta { timestamp_ms: u64, channel: u8, rssi_dbm: i8 }
pub struct Detector<const BSS: usize, const TX: usize, const W: usize, const RC: usize>;
impl Detector { new(DetectorConfig) -> Result<Self, ConfigError>;
                observe(&mut self, RxMeta, &[u8], &Policy) -> Result<ObserveReport, ParseError>;
                observe_frame(&mut self, RxMeta, &MgmtFrame, &Policy) -> Result<ObserveReport, ParseError>;
                expire(now_ms) -> usize; stats(); reason_stats(); bss() -> Iterator<&BssState>;
                bss_state(&MacAddr); bss_len(); flood_len(); now_ms(); clear() }
pub struct BssState { bssid, first_seen_ms, last_seen_ms, tsf, beacon_interval, ds_channel,
                      security, mfpr, tsf_regressions }
pub type DefaultDetector = Detector<32, 8, 16, 16>;
pub struct ObserveReport { findings() -> impl Iterator<Item=&Finding>, dropped(), len() }
pub struct Finding { kind: FindingKind, severity: Severity, at_ms, channel, rssi_dbm }
pub enum FindingKind { TeardownFlood{..}, GroupTeardownFlood{..}, UnprotectedTeardown{..},
                       RogueBssid{..}, SecurityMismatch{..}, UnexpectedChannel{..},
                       PmfNotAdvertised{..}, TsfRegression{..}, DsChannelMismatch{..},
                       BeaconIntervalChanged{..}, SecurityChanged{..} }
pub struct ReasonStats<const R: usize>;  // sorted (code, deauth, disassoc) + overflow + encrypted
```

## Input/output formats

- Input frame: the 802.11 MAC frame starting at Frame Control, little-endian
  fields, no radiotap/PPI header. FCS excluded (`parse`) or present and
  stripped without verification (`parse_with_fcs`; ESP-IDF's `sig_len`
  includes the FCS).
- Management header: FC(2) Duration(2) A1(6) A2(6) A3(6) SeqCtl(2) = 24
  octets; if FC bit 15 (+HTC/Order) is set, HT Control (4) follows (28 octets).
  A1 = receiver/destination, A2 = transmitter/source, A3 = BSSID.
- Protocol version must be 0 and type must be 0 (management); otherwise
  `ParseError::UnsupportedProtocolVersion` / `NotManagement`.
- Deauth/Disassoc body: Reason Code u16 LE, then optional elements (vendor
  specific, Management MIC element ID 76 for group-addressed frames under BIP).
  With the Protected bit set, the body is CCMP-protected and the reason is
  unavailable (`reason = None`).
- Beacon/Probe Response body: Timestamp u64 LE (TSF, µs), Beacon Interval u16
  LE (TU), Capability Information u16 LE (bit 0 ESS, bit 1 IBSS, bit 4
  Privacy), then elements `id(1) len(1) body(len)`. Only SSID (0), DS
  Parameter Set (3, length 1) and RSN (48) are interpreted; first occurrence
  wins; the walk stops at a truncated element or after `ELEMENT_WALK_LIMIT`
  (256) elements.
- RSNE: Version(2) Group(4) PairwiseCount(2) + 4·n, AKMCount(2) + 4·m,
  RSN Capabilities(2); later fields absent → capabilities `None` (spec default
  0: no MFPR).
- Timestamps: caller-supplied `u64` milliseconds on a monotonic clock. 32-bit
  µs hardware timestamps must be extended by the caller.

## Invariants

- No panic on any input; all reads via `split_first_chunk`/`get`/checked
  arithmetic; loops bounded by input length, `ELEMENT_WALK_LIMIT`, table
  capacities and caller policy slice lengths.
- Detector time never moves backwards: input up to `reorder_tolerance_ms`
  older than the latest is clamped to the latest; larger regressions are a
  clock reset that clears flood state and rebases BSS timestamps (counted in
  stats).
- Sliding window: a teardown at time `t` counts at time `now` iff
  `now - t < flood_window_ms`. A flood finding fires when the count of
  frames in the window (ring of the last `W` frames) reaches the threshold
  (`>=`). Threshold ≤ `W` is enforced by `Detector::new`.
- Re-alert suppression: the same flood key / the same BSS finding kind is
  reported at most once per `realert_interval_ms`.
- Tables never exceed their const capacity. Eviction when full: least recently
  seen entry, ties → smallest MAC address. Expiry: `now - last_seen >=
  idle_timeout_ms`. Both deterministic.
- Findings: at most `MAX_FINDINGS_PER_FRAME` (8) per frame, extra counted as
  dropped.
- `Debug` of `MacAddr`, `KnownNetwork`, `BeaconInfo`, `Finding` never prints the
  three low octets of a MAC address or SSID bytes; `Display` of `Finding` uses
  the redacted form.

## Resource limits

Estimates, not measurements (64-bit host layout; 32-bit targets slightly smaller):

- BSS slot (`BssState` + suppression state) ≈ 64 bytes → `BSS = 32`: ≈ 2 KiB.
- `FloodEntry<W>` ≈ 2·(8·W + 16) + 56 bytes → `W = 16`: ≈ 350 bytes; `TX = 8`: ≈ 2.8 KiB.
- `ReasonStats<16>` ≈ 16·12 + 16 ≈ 210 bytes.
- `DefaultDetector` ≈ 5 KiB total; `ObserveReport` ≈ 8·72 bytes.
- Per frame: O(BSS + TX·W + RC + policy size) work; no heap, no recursion.

## Error model

- `ParseError` (`#[non_exhaustive]`, `Copy`): `Truncated { field: Field }`,
  `UnsupportedProtocolVersion(u8)`, `NotManagement { frame_type: u8 }`.
- `ConfigError` (`#[non_exhaustive]`, `Copy`): `ZeroWindow`, `ZeroThreshold`,
  `ThresholdExceedsCapacity { threshold, capacity }`.
- `Detector::observe` returns `ParseError` for frames it cannot parse and
  counts them (`malformed`, `non_management`); detector state is otherwise
  unaffected (but the clock advances only on parsed frames).
- Unknown subtypes → `MgmtSubtype::Reserved(n)`; unknown reason codes →
  `ReasonCode::Other(n)`.

## Dependencies / features

No runtime dependencies. Features `alloc`, `std` (skeleton, no API depends on
them). Dev: `proptest = "1"`. Fuzz: `libfuzzer-sys = "0.4"` in `fuzz/`.

## Licensing rationale

Independently written from public documentation listed above; no code from
Kismet, Wireshark or other GPL tools was read. `ieee80211`/`radiochron`
sources were read only to assess scope (MIT OR Apache-2.0), no code copied.
Package license MIT OR Apache-2.0.

## Threat model

- Inputs are attacker-controlled radio frames: everything is bounds-checked
  and bounded.
- Spoofing: an attacker can forge any address, including the BSSID; findings
  are indicators, not attribution. Floods keyed by transmitter can be evaded by
  randomizing A2 (hence the default key is the BSSID, A3).
- Table exhaustion: many spoofed BSSIDs (beacon flood) or transmitters can evict
  legitimate BSS baselines (TSF, interval) or flood counters; eviction is LRU
  and counted (`bss_evictions`, `flood_evictions`) so the operator can see it.
- False positives: AP reboot (TSF regression, broadcast deauth), legitimate
  roaming/load-balancing deauths, adjacent-channel reception on 2.4 GHz (DS
  channel mismatch), peers that lost keys sending unprotected deauth with PMF
  (reason 6/7). Thresholds and tolerances are configurable; defaults are
  heuristics, not calibrated values.
- Privacy: MAC addresses are personal data; `Debug`/`Display` redact. Full
  addresses only via `MacAddr::octets()`. Findings reference allowlisted
  networks by index, never by SSID bytes.

## Synthetic examples

All addresses are locally administered (`02:00:00:00:00:xx`); SSIDs such as
`lab-net`. Example: 10 unprotected deauths from `02:00:00:00:00:01` to
broadcast within 1 s → `GroupTeardownFlood` (default group threshold 3) and
`TeardownFlood` (default threshold 10) once each.

## Acceptance cases

- Header: every field offset decoded from a byte-commented fixture; +HTC
  header; truncation at every length 0..len returns `Truncated` with the right
  field; protocol version ≠ 0 and non-management types rejected; reserved
  subtypes 7 and 15 → `Reserved`.
- Bodies: deauth/disassoc reason codes; protected teardown → reason `None`;
  MMIE detection; beacon/probe response fixed fields; SSID/DS/RSN extraction;
  RSN truncated at every field boundary; malformed element walk flagged.
- Flood: threshold−1 → no finding; exactly threshold → finding; window
  rollover (frame at `now - window` not counted); re-alert suppression;
  non-monotonic input clamp; large backwards jump resets; `u64::MAX` timestamps.
- PMF: configured BSSID, network-declared, observed MFPR; protected unicast
  not flagged; group with MMIE not flagged; non-PMF BSS not flagged.
- Evil twin: unknown BSSID, security mismatch, channel outside set, PMF not
  advertised, hidden SSID ignored, empty BSSID list skips the BSSID check.
- Beacon anomalies: TSF regression beyond/within tolerance, DS mismatch with
  tolerance and unknown rx channel, interval change, security change,
  suppression and re-alert.
- Tables: eviction order, expiry boundary, capacity 0.
- Proptest: arbitrary bytes and observation sequences never panic and keep
  table bounds. Fuzz target `observe_frames`.

## Validation status

NOT_RUN. Nothing compiled or executed.

## Open questions

- TSF clock-skew fingerprinting (Jana & Kasera) and sequence-number gap
  analysis would strengthen spoofing detection; deferred (YAGNI).
- Whether to pin allowlisted BSS entries against eviction.
- ESP32-S3 adjacent-channel reception behaviour should be measured to choose a
  DS-channel tolerance default.
