# Specification: embedded-sec-wmbus-metadata

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD (receiving needs an external 868 MHz radio) |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-55 |

## Problem

Water, heat, gas and electricity meters send their readings by Wireless M-Bus, often every few
seconds, and anybody nearby can receive them. How well a telegram is protected is written in clear in
its headers: the security mode, how much is encrypted, and whether there is an authentication code.
An operator of meters, or somebody who checks their own meter, wants to know that without a key and
without reading consumption.

The crate takes one frame that the caller's radio has already received and decoded. It returns the
header metadata, a statement about the protection, and findings. A small tracker compares frames of
the same meter over time.

## Non-goals

- No radio access, no sending, no decoding of the 3-out-of-6 or Manchester line code.
- No decryption, no keys, no check of an authentication code. "Present" never means "correct".
- No decoding of data records. Two things look at data bytes: a test whether clear bytes behind the
  encrypted part are only filler (`2F`), and a test whether data that claims to be encrypted starts
  with the clear marker `2F 2F`. Neither returns data.
- No frame format C (OMS LPWAN), no wired M-Bus frames, no reassembly of fragments.
- No statement about conformity with OMS or with German law.

## Evidence of gap

Checked 2026-12-23 on crates.io (queries: wmbus, wireless m-bus, mbus, m-bus, meter bus, oms, smart
meter, en13757, en 13757, dlms) and with a GitHub repository search (`wmbus`, Rust). A negative search
is not proof of absence. The sources were read, nothing was built.

| Crate | Licence | `no_std` | Mode, configuration field, authentication layer | Judges them |
|---|---|---|---|---|
| `mbus-kit` 0.5.0 | MIT OR Apache-2.0, both files in the archive | yes, no allocation in the core; Rust 1.85, edition 2024 | all three, plus extended link layer, format A and B, fragments, decryption with a key | no, see below |
| `m-bus-oms-rules` 0.9.0 | MIT in `Cargo.toml`, no licence file | `no_std` with `alloc`; edition 2024 | takes fields that something else decoded | conformity with OMS 5.0.1: listed mode, candidate profile, type of authentication, history of access numbers |
| `m-bus-parser`, `m-bus-core`, `m-bus-application-layer` 0.9.0 | MIT; only `m-bus-parser` has the file | yes without `std` | mode and configuration field | no |
| `wireless-mbus-link-layer` 0.9.0 | MIT in `Cargo.toml`, no licence file | yes without `std` | none; format A only | no |
| `smgw-lmn` 0.10.0 | MIT OR Apache-2.0 | yes; Rust 1.90 | receiving side of a gateway, with keys (only manifest and file list seen) | not seen |

Seen in search results only, not opened: `mbusparse`, `meterbus-wired-datalink`,
`wired-mbus-link-layer`, `m-bus-manufacturer`, `crc16-en13757-fast`; on GitHub `rmja/wmbus` (the
search result shows no licence), `KrystianD/apator_wmbus_mqtt`, `MadsHolten/home-rf`.

### Why not REUSE `mbus-kit`

It decodes everything that this crate needs, and more. It is the better choice for reading one's own
meter with a key. For the question "how well is this protected" it lacks:

1. A judgement. Nothing in it says that a mode is obsolete, that data is only partly encrypted, or that
   authentication is missing. `Header::security()` returns mode 0 if there is no header at all, and an
   unknown CI field becomes `Body::Unsupported`, without a statement.
2. State. Its documentation leaves the comparison of counters to the caller. It has no memory of the
   mode of a meter and no list of known meters.
3. Privacy by default. `Address` and the readings are plain values.
4. Findings for inconsistent frames. Several contradictions that matter here are plain errors there.

A bridge to it was considered. It needs Rust 1.85, this repository uses 1.81. The part that would be
reused is about 300 lines of header parsing, so an own bounded parser is smaller than the bridge.
`m-bus-oms-rules` is the closest work in content. It checks conformity and needs `alloc`; it has no
fixed capacity, no memory of a mode that became weaker, no baseline, and it keeps raw addresses.

`wmbusmeters` and `rtl-wmbus` are GPL. They were neither read nor used.

## Sources

"Read" means that the text of the section was read. All facts are in own words.

| Id | Source | Used for |
|---|---|---|
| S1 | OMS Specification Vol. 2 Primary Communication, issue 5.0.1 (2023-12), read | most facts |
| S2 | OMS Vol. 2 issue 4.1.2 (2016-12), §6.2, read | field order and bits of the authentication layer |
| S3 | OMS Vol. 2 issues 3.0.1 (2011-01) and 4.0.2, read in parts | status byte, obsolete modes 2, 3, 4 |
| S4 | OMS Vol. 2 Annex E, release B 2.0.3 (2020-10), read | Smart Meter Gateway and IDIS |
| S5 | BSI TR-03109-1 version 1.1 (2021-09-17), §3.3.4 to §3.3.5, read | German requirements on the gateway |
| S6 | CRC catalogue, entry CRC-16/EN-13757, read | CRC parameters |
| S7 | C. Brunschwiler, "Wireless M-Bus Security", Compass Security, version 1.01 (2013-06-30), §4.2.3, §4.2.7, §4.3, read. It describes drafts of EN 13757 | format B, extended link layer 8D, known weaknesses |
| S8 | `mbus-kit` 0.5.0, source read for comparison, nothing copied | see "second-hand" |
| S9 | prEN 13757-7:2023, preview pages (table of contents only) | names of modes 1, 8 and 9 |
| S10 | RFC 5246 §6.2.1 | TLS record types |
| S11 | STMicroelectronics AN4772 Rev 1, §5.2, read by reviewer-56 | independent check of formats A and B |
| S12 | OMS Vol. 2 Annex N release E (2023-12), read in parts by reviewer-56 | comparison with example telegrams |
| S13 | OMS Vol. 2 Annex F release C (2023-12), §F.3, read by reviewer-56 | mode 13: protocol type, record header |

**Not read:** the bodies of EN 13757-3, -4 and -7 (paid), and BSI TR-03109-3. There is a version 2.0 of
TR-03109-1; only its title was seen in a search result.

### Second-hand facts

These are not in the free OMS text that was read:

| Fact | Known from |
|---|---|
| Format B: position of its CRCs, invalid totals 129 and 130 | S7 (block sizes), S8, S11 (no CRC behind the address; 10 + 1 + 115 bytes before the first CRC; L − 129 bytes in the last block) |
| Extended link layer 8D: session number, its three parts, payload CRC inside the encrypted part | S7, S8 |
| Extended link layer 8F: receiver address before the session number | S8 |
| CI 69, 6A, 6B, 73, 78, 79, 7B | S8 |
| CI A0 to B7 are manufacturer specific | secondary sources |
| Names of modes 1, 8 and 9 | S9; body not read, so modes 8 and 9 are not judged |

## Input and output formats

### Framing

| `Framing` | Length byte L counts | Total | CRCs |
|---|---|---|---|
| `FormatA` (S1 §5.2.2) | bytes after itself, without CRCs | 1 + L + 2 + 2 × ceil((L − 9) / 16) | after byte 10, then after each 16 bytes and at the end |
| `FormatB` (S7, S8) | bytes after itself, with CRCs | 1 + L | at the end of the first 128 bytes or of the frame; a second one if the frame is longer |
| `CrcRemoved` | bytes after itself, without CRCs | 1 + L | not present, not checked |
| `Unknown` | – | – | only the first 10 bytes are read |

Check of the format A formula: L = 46 gives 1 + 46 + 2 + 2 × 3 = 55 bytes, as in the example in OMS
Annex N.2.1.

CRC-16/EN-13757 (S6): polynomial 0x3D65, start 0, not reflected, inverted at the end, check value
0xC2B7 for "123456789", high byte first on air.

If the caller states `CrcRemoved` but the CRCs of format A or B fit, the frame is not judged. A frame
that really has no CRCs meets this by chance in about 1 of 65536 cases.

### Layers

| Layer | CI | Fields read |
|---|---|---|
| Link | – | C field, manufacturer, identification number, version, device type |
| Extended link | 8C, 8E (S1 §5.2.2.2); 8D, 8F (second-hand) | communication control, access number, receiver address, session number |
| Authentication and fragmentation | 90 (S2 §6.2, S1 §6) | fragment position, type and length of the code, key information, message counter, message length |
| Transport | S1 §2.2 Table 1 | address (long header), access number, status, configuration field, extension of modes 7, 10, 13 |

Direction: from the C field (S1 §5.2.4 Tables 15 and 16). C field 00 is an acknowledgement from either
side, so its direction is unknown; then the CI field decides. If both disagree, the direction is
unknown and the status byte is not read as a statement of the meter.

### Security modes

| Mode | Meaning | Extent of encryption read from | Judged as |
|---|---|---|---|
| 0 | none (S1 §9.3.4) | – | clear |
| 1 | manufacturer specific (S9) | – | cannot be judged |
| 2, 3 | DES (S3: obsolete) | not known | obsolete |
| 4 | AES-CBC with a static start value (S3: not recommended, deprecated) | bits 7 to 4, blocks of 16 | obsolete |
| 5 | AES-CBC, fixed key (S1 Table 19) | bits 7 to 4 | encrypted; no authentication unless the authentication layer carries a code |
| 7 | AES-CBC, key per message (S1 Table 20) | bits 7 to 4 | encrypted; needs the authentication layer with counter and code |
| 10 | AES-CCM, key per message (S1 Tables 22, 23) | bits 7 to 0, bytes | encrypted and with a tag |
| 13 | TLS (S1 Table 24, S13) | bits 7 to 0, bytes | complete TLS records of application data, protocol type 1: encrypted and authenticated; anything else: cannot be judged |
| 8, 9 | AES-CTR, AES-GCM by name (S9) | not known | cannot be judged |
| 6, 11, 12, 14, 15, above | reserved or special | – | cannot be judged |

A value of all ones in the extent field means "everything" for modes 5, 7 and 10 (S1 §7.2.4). For mode
13, S13 always requires 255. For mode 4 the same rule is an assumption. It makes no difference in one frame: 15
blocks are 240 bytes, and behind the shortest header with a mode a frame has at most 241. Mode 10 is judged only with the
layout that S1 §7.2.4.5 requires (Z = 1, OO = 01).

### What the rules say

- S1 §9.1: wireless communication with consumption data shall be encrypted; for wired it is optional.
- S1 Table 43: profile A is mode 5 without a code, B is mode 7 with an 8-byte CMAC, C is mode 13, D is
  mode 10. Note g: profile A will be deprecated and is not recommended for new developments.
- S1 Table 42: application errors and pure transport frames are sent in clear by rule, and alarms (74, 75) may
  be. Selections with a header (53, 55 to 57, 67, 68) and time settings (62, 6C, 6D) must be encrypted if a
  security profile is used; in clear they give only the Info finding `ServiceDataNotEncrypted`. M-Bus
  responses may be encrypted in part, and some data points must be in clear.
  Note b: DLMS and SML can protect their data in the application layer instead. For these and for
  security transfer (CI 60, 61, 64, 65, 7C to 7F, C3 to C6), data that the transport layer does not encrypt
  cannot be judged. It is not called clear.
- S1 §9.1: a device does not change its security profile by itself.
- S5 §3.3.4: the gateway accepts readings only if they were received confidential, intact and authentic.
  §3.3.4.2: for one-way meters with a symmetric method and a key per device. The text names no wM-Bus
  security mode; it refers to TR-03109-3, which was not read.
- S4 §E.1: OMS names profile B for one-way and profile C for two-way radio meters at a Smart Meter
  Gateway. §E.2: an IDIS gateway accepts profiles A and B.

So mode 5 is allowed by OMS and still gives a finding: without a code, a receiver cannot notice changed
data. S7 §4.3.3 describes how such changes work.

## Findings

Severities are this crate's own.

| Group | Codes |
|---|---|
| Frame | `FrameMalformed`, `CrcMismatch`, `FramingContradicted`, `TrailingBytes`, `DirectionConflict` |
| Cannot be judged | `FramingUnknown`, `CiNotJudged`, `ModeNotJudged`, `LinkEncryptionNotJudged`, `AuthenticationTypeNotJudged`, `FragmentNotJudged`, `ApplicationProtectionNotJudged` |
| Protection | `ApplicationDataNotEncrypted`, `ServiceDataNotEncrypted`, `PartlyEncrypted`, `ObsoleteMode`, `NoMessageAuthentication`, `LinkEncryptionWithoutAuthentication`, `AuthenticationLayerIncomplete`, `AuthenticationLayerInconsistent`, `ShortAuthenticationCode`, `ConfigurationInconsistent`, `PlaintextMarkerVisible` |
| Address | `AddressNotUnique`, `AddressUnusual`, `DataFromAnotherDevice` |
| Statement of the meter | `MeterReportsLowPower`, `MeterReportsPermanentError`, `MeterReportsTemporaryError`, `MeterReportsAlarm`, `MeterReportsApplicationError`, `MeterReportsManufacturerStatus` |
| Over time | `ProtectionWeakened`, `SecurityModeChanged`, `AccessNumberReused`, `SessionNumberReused`, `SessionNumberDecreased`, `MessageCounterReused`, `MessageCounterDecreased`, `NumberStandsStill`, `UnknownMeter` |

There is no standard bit for tampering (S3 Table 9, S1 Table 17). A meter can show it as "abnormal
condition or alarm" or in the three manufacturer bits. The crate reports both and does not call them
tampering.

"Mode 0 with a wired address": a radio adapter sends data of a wired meter. The link address is the
adapter, the long header holds the meter (S1 §3.1.3, §3.3). The crate reports `DataFromAnotherDevice`
and, for mode 0, also `ApplicationDataNotEncrypted`: the exception for wired links ends at the adapter.

## Over time

`Tracker<N>` holds N meters. It never evicts. If it is full, it says so.

- Protection is ordered (own order): clear, partly, obsolete, encrypted without a code, encrypted with a
  code. The best level that a meter has certainly shown is kept. A frame that is certainly below it
  gives `ProtectionWeakened`. Unknown is not compared.
- The access number is 8 bits, counts only synchronous transmissions, and starts at a random value
  (S1 §7.2.2.1). A smaller number therefore proves nothing and gives no finding. The same number with
  other content in two synchronous frames does.
- The message counter rises by 1 per message and does not wrap (S1 §9.3.2.2). There is one counter per key
  (S1 §9.3.1), and it starts again at 0 with a new master key. Two keys per meter are kept.
- The session number holds a time in minutes and a counter (S7 §4.2.7). It is compared only for frames
  that the meter sends by itself.
- Frames with the hop bit set are copies from a repeater and are not compared.
- The same frame again can be a repeater, a second receiver or a replay. These cannot be told apart. A
  number that stands still for `still_limit` frames (default 16, own value) gives a finding.

## Privacy

`Debug` hides addresses, session numbers and message counters. The tracker returns a slot number, which
has no meaning outside this tracker. With the feature `pseudonymize`, a keyed HMAC-SHA256 token tells
frames of the same meter apart across devices.

## Public API (sketch)

```rust,ignore
pub fn analyze(frame: &[u8], framing: Framing) -> Report;
pub fn probe_framing(frame: &[u8]) -> Framing;
pub fn crc16(data: &[u8]) -> u16;
impl<const N: usize> Tracker<N> {
    pub const fn new(policy: TrackerPolicy) -> Self;
    pub fn add_known(&mut self, meter: MeterAddress, expected: Option<Protection>) -> Result<MeterSlot, Error>;
    pub fn observe(&mut self, report: &Report) -> Observation;
}
```

## Invariants

- No panic for any input. No unbounded loop: at most 290 bytes of a frame are looked at.
- Every report has a `Protection` value; what cannot be judged is `Unknown` with a reason and has a
  finding.
- A frame with a wrong CRC yields no metadata.
- `Report` contains no data bytes.

290 is the longest format A frame: L = 255 gives 1 + 255 + 2 + 2 × 16.

## Resource limits

No heap. `Report` below 512 bytes, a tracker entry about 112 bytes (estimates for 32-bit targets, not measured).

## Error model

`Error` (`#[non_exhaustive]`): `Empty`, `LengthField`, `Truncated`, `CrcMismatch`, `FramingContradicted`,
`HeaderTruncated`, `AuthenticationLayer`, `TrackerFull`, `KeyRejected`. `analyze` turns errors into
findings.

## Dependencies and features

None by default. `pseudonymize`: `hmac` 0.12, `sha2` 0.10, `zeroize` 1.6 to 1.8. Development: `proptest`.

## Licensing rationale

Own implementation from the sources above. No code from other projects. The example telegrams of OMS
Annex N carry a copyright notice without a permission to redistribute, so they are not copied; they are
named in `docs/validation.md` for a comparison by hand.

## Threat model

Everything in a frame can be forged by anybody with a transmitter. A forged frame can raise findings for
a meter, fill the tracker, or raise the level that a meter is measured against. A finding is a reason to
look, not proof. A meter that encrypts with a badly chosen key looks the same as a good one.

## Acceptance cases

- CRC check value and three values derived by hand.
- Format A, B and removed CRCs give the same report for the same content.
- Mode 0, 5 (all, part, none), 7 with and without code, 10, 13, 4, 2, 1, 8 and 15.
- Extended link layer with encryption; with an unknown encryption value; with nothing behind it.
- First, middle and last fragment.
- DLMS, SML and security transfer without encryption by the transport layer.
- Adapter with a wired meter in clear.
- Unknown CI, unknown framing, contradicted framing, cut frames at every length.
- Tracker: weaker protection, repeated and decreasing numbers, repeater copies, baseline, full table.
- `Debug` shows no address.

## Validation status

NOT_RUN. Nothing was compiled or executed. No comparison with real telegrams. Example telegrams of S12 were
compared with the code by reading; see `docs/validation.md` of the package.
