# Specification: embedded-sec-wifi-inventory

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-02 |

## Problem

During an authorized wireless survey a microcontroller hears beacons and probe
responses from access points. The operator needs a bounded, allocation-free
table of those access points keyed by BSSID: SSID (0–32 octets, hidden flag),
channel, last RSSI, first/last seen (caller clock), seen count and an opaque
security summary byte produced elsewhere. The table must behave
deterministically when full (reject or evict the least recently seen entry),
support age-based expiry and iterate in a stable order.

BSSIDs and SSIDs are identifiers and can be personal data (a phone hotspot's
SSID often contains a person's name). Exports therefore need truncation or
masking of BSSIDs, SSID suppression, and an optional keyed pseudonymisation
so that records from different exports can be correlated without revealing
the raw identifier. The locally-administered bit (set by most randomized MAC
addresses) should be surfaced.

## Non-goals

- No frame parsing (callers extract BSSID/SSID with a parser such as
  `ieee80211`) and no security-profile interpretation (the security byte is
  opaque; see a separate `wifi-security-profile` package).
- No radio control, active probing, association or transmission.
- No hidden-SSID "decloaking": the stored SSID is the latest one observed,
  exactly as received.
- No OUI-to-vendor lookup (would require a registry dataset).
- No persistence or serialization format.

## Evidence of gap

Checked 2026-12-19. Negative search results are not proof of absence.

crates.io API queries: "access point inventory", "bssid", "wifi scan",
"mac address randomized", "heapless map", "ieee80211".

| Crate | Version | URL | License | no_std | Relevant content | Missing |
|---|---|---|---|---|---|---|
| `radiochron` | 0.6.0 | https://github.com/sergii-ziborov/radiochron (Cargo.toml, `src/embedded.rs` at `main`) | MIT OR Apache-2.0 | `no_std + alloc` only; unconditional `serde_json` | `BssEntry` scan lists in `Vec`, findings | No fixed-capacity keyed table, eviction/expiry policy or privacy export identified |
| `macaddr` | 1.0.1 | https://github.com/svartalf/rust-macaddr | Apache-2.0 OR MIT | category `no-std` | MAC-48/EUI-64 types | Type only; no inventory, masking or pseudonymisation |
| `eui48` | 1.1.0 | https://github.com/abaumhauer/eui48 | MIT/Apache-2.0 | not verified | EUI-48 parse/format | Same |
| `advmac` | 1.0.3 | https://github.com/GamePad64/advmac | MIT | not verified | MAC types | Same |
| `heapless` (not re-verified here) | — | https://crates.io/crates/heapless | MIT OR Apache-2.0 | yes | `FnvIndexMap`, `Vec` | Generic containers; no AP semantics, eviction policy, expiry or privacy view |
| `wifi_scan`, `nearby`, `wl-nl80211`, `corewlan` | various | crates.io | various | no | Host OS scan results | Host-only |

Decision: **CREATE** a small self-contained table (a 6-octet newtype is
duplicated instead of depending on a MAC crate, per the architecture standard).
**REUSE** RustCrypto `hmac` + `sha2` for pseudonymisation (no custom crypto).

## Public API (sketch)

```rust,ignore
pub struct Bssid([u8; 6]);          // redacting Debug, Ord
impl Bssid { fn new([u8;6]); fn from_slice(&[u8]) -> Result<..>; fn octets();
             fn is_locally_administered(); fn is_group(); fn oui() -> [u8;3]; }
pub struct Ssid { .. }              // 0..=32 octets, redacting Debug
impl Ssid { fn new(&[u8]) -> Result<..>; fn empty(); fn as_bytes(); fn len(); fn is_hidden(); fn as_str() -> Option<&str> }
pub struct ApObservation { pub bssid, pub ssid, pub channel: u8, pub rssi_dbm: i8,
                           pub security_flags: u8, pub timestamp_ms: u64 }  // #[non_exhaustive] + new()
pub enum EvictionPolicy { RejectNew, EvictLeastRecentlySeen }
pub enum ObserveOutcome { Inserted, Updated, Evicted(Bssid) }
pub struct Inventory<const N: usize> { .. }
impl<const N: usize> Inventory<N> {
    fn new(EvictionPolicy) -> Self;
    fn observe(&mut self, &ApObservation) -> Result<ObserveOutcome, Error>;
    fn get(&self, &Bssid) -> Option<&ApEntry>;
    fn remove(&mut self, &Bssid) -> Option<ApEntry>;
    fn expire(&mut self, now_ms: u64, max_age_ms: u64) -> usize;
    fn iter(&self) -> impl Iterator<Item = &ApEntry>;          // ascending BSSID
    fn export_iter(&self, ExportPolicy) -> impl Iterator<Item = ExportedAp>;
    fn count_locally_administered(&self) -> usize;
    fn len(); fn is_empty(); fn capacity(); fn clear(); fn eviction_policy();
}
pub enum BssidMask { Full, OuiOnly, ZeroLowerBits(u8), Omit }
pub enum SsidExport { Full, LengthOnly, Omit }
pub struct ExportPolicy { .. }      // new(BssidMask, SsidExport) -> Result; Default = OuiOnly + LengthOnly
pub struct MaskedBssid([u8; 6]);    // Display "aa:bb:cc:00:00:00"
pub struct ExportedAp { .. }

#[cfg(feature = "pseudonymize")]
pub struct PseudonymKey { .. }      // 32 bytes, redacting Debug, zeroized on drop
pub struct Pseudonymizer { .. }
impl Pseudonymizer { fn new(PseudonymKey); fn bssid_token(&Bssid) -> Result<PseudonymToken, Error>;
                     fn ssid_token(&Ssid) -> Result<PseudonymToken, Error>; }
pub struct PseudonymToken([u8; 32]); // Display lower-case hex
```

## Input/output formats

- BSSID: 6 octets in transmission order as printed (`aa:bb:cc:dd:ee:ff`).
  IEEE Std 802-2014 clause 8 (MAC address format, paraphrased): the least
  significant bit of the first octet is the Individual/Group bit; the next bit
  (0x02) is the Universal/Local bit. `is_locally_administered()` tests 0x02.
  Randomized client/AP MAC addresses normally set this bit, but a set bit does
  not prove randomization (any administratively assigned address sets it).
  `oui()` returns the first three octets; it identifies a registered
  organization only when the U/L bit is clear.
- SSID: IEEE Std 802.11-2020 clause 9.4.2.2 (SSID element, paraphrased): 0–32
  octets, arbitrary bytes, not necessarily UTF-8. A zero-length SSID or one made
  only of zero octets is reported as hidden (`is_hidden()`), matching common
  AP behaviour for "hidden" networks.
- Channel: opaque `u8` as supplied (this package does not validate bands; see
  `embedded-sec-wifi-channel-metrics` for validated channels).
- Security summary: opaque `u8` flags defined by the caller.
- Masking: `OuiOnly` keeps octets 0–2 and zeroes 3–5. `ZeroLowerBits(n)`
  zeroes the `n` least significant bits of the 48-bit address (0 ≤ n ≤ 48;
  larger values are rejected by `ExportPolicy::new`). `Omit` exports no BSSID.
- Pseudonym token (feature `pseudonymize`):
  `HMAC-SHA256(key, label ‖ 0x00 ‖ data)` with
  label `b"embedded-sec-wifi-inventory/bssid/v1"`, data = 6 octets, or
  label `b"embedded-sec-wifi-inventory/ssid/v1"`, data = length octet ‖ SSID
  octets. The labels give domain separation between BSSID and SSID tokens. This
  is an application construction on top of standard HMAC (RFC 2104) and
  SHA-256 (FIPS 180-4); it is not a standardized pseudonymisation scheme.
  Tokens are stable for a given key, so they are linkable across exports that
  share the key; rotate the key to break linkage.

## Update semantics

- New BSSID: inserted with `first_seen = last_seen = timestamp`, `seen_count = 1`.
- Known BSSID: `seen_count` saturating +1; `first_seen = min`; if
  `timestamp >= last_seen` the SSID, channel, RSSI and security byte are
  replaced and `last_seen = timestamp`; older (out-of-order) observations only
  update the count and `first_seen`.
- Full table, `RejectNew`: `Err(Error::InventoryFull)`, table unchanged.
- Full table, `EvictLeastRecentlySeen`: the entry with the smallest
  `last_seen` (ties: smallest BSSID) is removed and returned in
  `ObserveOutcome::Evicted`, but only if its `last_seen <= timestamp` of the new
  observation; otherwise `Err(Error::InventoryFull)` (a stale observation never
  evicts fresher data). `N = 0` always yields `InventoryFull` for new BSSIDs.
- `expire(now, max_age)` removes entries with `now.saturating_sub(last_seen) >
  max_age`; entries "from the future" are kept.

## Invariants

- Entries are stored contiguously and sorted by BSSID; lookups use binary
  search; iteration order is independent of insertion history.
- No duplicate BSSIDs. `len() <= N`.
- `Debug` of `Bssid` prints only the first three octets; `Debug` of `Ssid`
  prints only length and hidden flag; `PseudonymKey` never prints key bytes.
- No panics on any input; all counters saturate.

## Resource limits

Estimate (not measured): `ApEntry` ≈ 6 + 33 + 3 + 16 + 4 = 62 bytes → ~64 with
alignment; `Option<ApEntry>` ≈ 72 bytes. `Inventory<32>` ≈ 2.3 KiB,
`Inventory<64>` ≈ 4.6 KiB. `observe` is O(log N) lookup + O(N) shift/eviction
scan; `expire` is O(N). HMAC-SHA256 state is a few hundred bytes of stack
(not measured).

## Error model

`#[non_exhaustive] enum Error`: `SsidTooLong { len }`,
`InvalidBssidLength { len }`, `InventoryFull`, `InvalidMaskBits(u8)`,
`KeyRejected` (only produced with `pseudonymize`). `Debug + Clone + Copy +
PartialEq + Eq + Hash`, lowercase `Display`, `core::error::Error`.

## Dependencies / features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | skeleton feature; no API depends on it yet |
| `std` | no | implies `alloc` |
| `pseudonymize` | no | enables `hmac`, `sha2`, `zeroize` and the `pseudonym` module |

Version choice (verified 2026-12-19 against local registry sources and the
crates.io API): `hmac 0.13.0` requires `digest 0.11` and Rust 1.85 (edition
2024) and pairs with `sha2 0.11` (Rust 1.85/1.88). That exceeds this
repository's MSRV 1.81. The crate therefore pins the matching older pair
`hmac = "0.12"` (0.12.1, depends on `digest ^0.10.3` with `mac` feature, no
declared rust-version) + `sha2 = "0.10"` (0.10.9, `digest 0.10.7`, edition
2018). API used (digest 0.10.7 `src/mac.rs`, read locally): `Mac::new_from_slice`
(requires `KeyInit`, implemented by `Hmac<D>`), `Mac::update`,
`Mac::finalize() -> CtOutput`, `CtOutput::into_bytes()`. `zeroize` is pinned
`">=1.6, <1.9"` because 1.9.x declares Rust 1.85 (1.8.2 declares 1.60).

## Licensing rationale

Independently authored, `MIT OR Apache-2.0`. Dependencies `hmac`, `sha2`,
`zeroize` are `MIT OR Apache-2.0` / `Apache-2.0 OR MIT` (checked on crates.io
2026-12-19). No code from Kismet, airodump-ng, Wireshark or other GPL tools
consulted.

## Threat model

- Inputs (SSID bytes, BSSIDs, timestamps) are untrusted: SSID length is
  bounded at 32; timestamps may be out of order without panics.
- Table flooding (many spoofed BSSIDs) is bounded by `N`; with
  `EvictLeastRecentlySeen` an attacker can push out real entries; with
  `RejectNew` an attacker can fill the table. Both are documented trade-offs.
- Identifier leakage: redacting `Debug`; export policies default to
  `OuiOnly` + `LengthOnly`. `MaskedBssid` with `BssidMask::Full` exports the
  full address by explicit caller choice.
- Pseudonymisation: tokens are keyed; without the key an observer cannot
  recompute them, but anyone with the key can confirm a guessed BSSID/SSID
  (small input space: brute force over 2⁴⁸ BSSIDs or a dictionary of SSIDs is
  feasible for a key holder). Key bytes are zeroized on drop of
  `PseudonymKey`; the internal HMAC state of `hmac 0.12` is not zeroized.

## Synthetic examples

BSSIDs use locally administered synthetic addresses `02:00:00:00:00:01` etc.;
SSIDs are synthetic (`"lab-ap-1"`).

## Acceptance cases

- SSID length 0, 1, 31, 32 accepted; 33 rejected; all-zero SSID hidden.
- BSSID slice lengths 5/7 rejected; LA bit detected for `02:..`, not for `00:..`.
- Insert, update (count, first/last), out-of-order update keeps latest fields.
- Capacity N: RejectNew returns `InventoryFull`; Evict removes the oldest
  (ties by BSSID); stale observation cannot evict; N = 0.
- Expire boundaries: age == max_age kept, age == max_age + 1 removed; future kept.
- Iteration sorted by BSSID regardless of insertion order.
- Export masking: `OuiOnly`, `ZeroLowerBits(0/8/48)`, 49 rejected, `Omit`.
- Debug output contains no full BSSID/SSID bytes.
- Pseudonym: deterministic per key, differs across keys and across BSSID/SSID
  domains; key Debug redacted.
- Property test: arbitrary observation sequences never panic; `len() <= N`;
  iteration strictly increasing.

## Validation status

NOT_RUN.
