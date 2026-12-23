# Specification: embedded-sec-espnow-observation

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE (small receive-only parser plus link tracker; no runtime dependencies) |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-56 |

## Problem

ESP-NOW is Espressif's connectionless protocol. Protection is off unless both sides configure a key for each other,
and nothing on the device tells the owner which links run without it. The owner of several ESP32 devices wants to
know, from frames received by their own hardware: which links are unprotected, when a protected link stops being
protected, and when a device appears that is not on their list.

## Non-goals

- No radio access, no sending, no answers.
- No decryption, no keys, no key guessing. The crate does not say whether a key is a good one.
- No payload output. Only lengths are reported.
- No decoding of what applications put into the ESP-NOW body, for example the header of Espressif's `esp-now`
  component or encryption done by the application.
- No radiotap, PPI or pcap parsing.
- No statement about who sent a frame. Every address in an unprotected frame can be forged.

## Sources and how certain they are

The Wi-Fi library that builds and checks ESP-NOW frames is closed source. Every statement below is marked:

- **D**: documented by Espressif, or visible in its published source.
- **O**: observed by others in published captures or tools.
- **I**: IEEE 802.11 fact, taken from an open implementation or another package here. The standard's text was not read.
- **A**: assumption of this package.

| Fact | Mark | Source |
|---|---|---|
| Vendor-specific action frame: category 127, OUI `18:fe:34`, 4 octet random value, then at least one vendor element | D | ESP-NOW chapter, ESP-IDF v6.1.1 |
| Element: ID 221, length (at most 255), OUI, type 4, one octet with the version, body of 0 to 250 octets | D | same |
| Version octet: v1.0 bits 7-4 reserved, bits 3-0 version; v2.0 bits 7-5 reserved, bit 4 "more data", bits 3-0 version | D | same |
| v2.0 body up to 1470 octets in up to 6 elements (`1512 = 1470 + 6*7`) | D | same |
| ESP-IDF v5.4 and v5.4.1 allowed 1490 octets, 1470 since v5.4.2; before v5.4 only v1.0 | D | ESP-FAQ; `esp_now.h` at v5.4 and v5.4.5 |
| v2.0 reaches its length "by concatenating multiple vendor-specific elements in an action frame" | D | ESP-FAQ |
| "More data" is set on every element except the last | A | the name of the bit; the documentation does not define it |
| The version nibble is 1 for v1.0 | O | captures in ESP-IDF issue 2833, Hackaday log 154698, Nozomi paper figure 10 |
| The version nibble is 2 for v2.0 | A | no capture of a v2.0 frame was found |
| ToDS and FromDS are 0, Address 1 is the destination, Address 2 the source | D | ESP-NOW chapter |
| Address 3 is broadcast | D | ESP-NOW chapter |
| Address 3 is the receiver's address in unicast frames of an ESP8266 | O | issue 2833 (first capture), Hackaday log 154698 |
| The random value exists "to prevent relay attacks"; it stays the same in retries and changes between transmissions | D (purpose), O (behaviour) | ESP-NOW chapter; `ultra-espnow-sniff` README |
| A frame is repeated up to about 32 times if nobody acknowledges it, about 1 ms apart | O | `espnow-sniff` README; Hackaday log: about 20 ms in total |
| Unicast frames are protected with CCMP if the peer has an LMK; group frames cannot be protected | D | ESP-NOW chapter |
| CCMP: 8 octet header (PN0, PN1, 0, `0x20 \| key id << 6`, PN2..PN5) and 8 octet MIC | I | hostap `wlantest/ccmp.c` (BSD), read only |
| ESP-IDF's software CCMP function has a flag for ESP-NOW frames. It reads the same packet number octets and removes 8 octets in front and 8 at the end | D | `ccmp_decrypt` in ESP-IDF v6.1.1 `wpa_supplicant/src/crypto/ccmp.c` (BSD) |
| With that flag the function does not check the MIC itself. Whether the closed library does is not known | D | same |
| Protected ESP-NOW frame: Protected bit set, Address 3 broadcast, CCMP header, **key ID 3**, 16 octets longer than the readable form | O | Nozomi paper, figure 12: one capture, one pair of devices |
| Packet number 2 at sequence number 2, shortly after the start: the packet number probably starts again with the device | O | same figure, frame 8 |
| Category 127 is not a "robust" category, so ordinary management frame protection does not encrypt it | I | hostap `robust_action_frame` |
| Broadcast and unicast frames of one sender use separate sequence counters | O | Nozomi paper, figure 12 |
| Sequence numbers start again after deep sleep | O | `espnow-sniff` README |
| `rx_ctrl.sig_len` includes the 4 octet FCS; `esp-radio` removes it | D | ESP-IDF `simple_sniffer` example; `esp-radio` 1.0.0-rc.0 `sniffer.rs` |

Links:

- https://docs.espressif.com/projects/esp-idf/en/v6.1.1/esp32s3/api-reference/network/esp_now.html
  (read as `docs/en/api-reference/network/esp_now.rst` at tag v6.1.1; the frame format section is the same in
  v6.2-beta1 and on master, checked 2026-12-23)
- https://github.com/espressif/esp-idf/blob/v6.1.1/components/esp_wifi/include/esp_now.h (Apache-2.0)
- https://github.com/espressif/esp-idf/blob/v6.1.1/components/wpa_supplicant/src/crypto/ccmp.c (BSD)
- https://docs.espressif.com/projects/espressif-esp-faq/en/latest/application-solution/esp-now.html
- https://github.com/espressif/esp-idf/issues/2833
- https://hackaday.io/project/161896/log/154698-how-esp-now-really-works
- https://cdn.prod.website-files.com/645a4534705010e2cb244f50/67e3ab1eec0b2be8f630f641_Nozomi-Networks-WP-ESP-NOW.pdf
- https://github.com/sp4rkie/espnow-sniff and https://github.com/sp4rkie/ultra-espnow-sniff

## Evidence of gap

Searched on 2026-12-23: crates.io API with `esp-now`, `espnow`, `esp_now`, `802.11 frame`, `ieee80211`, `libwifi`,
`wifi intrusion detection`, and a web search. A negative result is not proof of absence.

| Crate | Version | License | What it does | What is missing |
|---|---|---|---|---|
| esp-radio | 1.0.0-rc.0 | MIT OR Apache-2.0 | driver with an ESP-NOW API and a sniffer callback; `no_std` | no frame analysis; Rust 1.100 |
| espnow-reliable | 0.1.0 | MIT OR Apache-2.0 | acknowledged delivery inside the ESP-NOW body; `no_std` | does not see 802.11 frames |
| pamoja-mesh | 0.2.1 | MIT | mesh framing inside the body; `no_std` | same |
| ieee80211 | 0.5.9 | MIT OR Apache-2.0 | 802.11 parser and builder with vendor action frames; `no_std` | Rust 1.87, no ESP-NOW elements, no analysis |
| libwifi | 0.5.0 | MIT OR Apache-2.0 | 802.11 parser; no `no_std` attribute in `lib.rs` | no ESP-NOW, no analysis |
| packet-dissector-ieee80211 | 0.6.3 | MIT OR Apache-2.0 | dissector, Rust 1.85 | no ESP-NOW, no analysis |
| radiochron | 0.6.0 | MIT OR Apache-2.0 | Wi-Fi diagnostics, `no_std` with `alloc` | no ESP-NOW |
| tnp | 0.2.0 | GPL-2.0-or-later | own protocol in action frames | other protocol; licence |

License and Rust version come from the crates.io API, the rest from the published archives. Outside Rust,
`espnow-sniff` (gawk and C, Unlicense) prints unencrypted ESP-NOW traffic with its payload. It was read for observed
behaviour; no code was taken.

Decision: CREATE. The parser is about 250 lines. A bridge to `ieee80211` would not help: it stops at the vendor OUI,
so the ESP-NOW part would still have to be written, and it raises the Rust version.

## Input

One 802.11 frame from Frame Control on, without radiotap header. The caller says whether the 4 octet FCS is still
there. Receive time in milliseconds; channel and signal strength are optional. All frames of one tracker must come
from one receiver.

## Classification of a frame

| Result | Condition |
|---|---|
| error `NotAction` | another type or subtype |
| error `Truncated` | the frame ends inside a field that is needed to classify it |
| `EspNow` | category 127, Espressif OUI, at least one element of type 4 |
| `EspressifOther` | category 127, Espressif OUI, no element of type 4 |
| `OtherAction` | another category or OUI |
| `Protected`, guess `Likely` | Protected bit, unicast receiver, Address 3 broadcast, valid CCMP header, long enough for ESP-NOW, key ID 3 |
| `Protected`, guess `Possible` | the same with another key ID |
| `Protected`, guess `CannotTell` | every other protected action frame |
| `Fragment` | fragment number above 0: the beginning is in another frame |

A frame with the Protected bit whose body can be read as category 127 and the Espressif OUI is not CCMP (octet 2 of a
CCMP header is 0, here it is `0xfe`). It is classified as `EspNow` with an issue, and neither counts as protected nor
as unprotected.

Subtype Action No Ack is read in the same way and marked as an issue, so that a change of subtype does not hide a
frame.

## Issues (deviations from the documented format)

DS bits set; Action No Ack; sender address is a group or zero; fragmented; element truncated; element too short;
foreign element; trailing octets (4 of them usually are an FCS that was not removed); reserved bits; "more data" does
not fit the element order (assumption, see above); more than one element in v1.0; versions differ; more than 6
elements; body above 1490 octets; Protected bit on a readable body.

Address 3 other than broadcast is reported as metadata, not as an issue, because ESP8266 devices do it.

## Findings

Severity and thresholds are this package's own.

| Code | Finding | Severity | Hint |
|---|---|---|---|
| ENO-001 | unprotected unicast frame | medium | no |
| ENO-002 | unprotected group frame: cannot be protected, everybody nearby can read it | low | no |
| ENO-003 | link was seen protected, now unprotected | high | no |
| ENO-004 | the baseline requires protection, the frame has none | high | no |
| ENO-005 | sender not in the baseline | high to a listed receiver, medium to a group, low otherwise | no |
| ENO-006 | listed sender, receiver not in the baseline | medium | no |
| ENO-007 | listed sender, listed receiver or group address, but the link is not listed | medium | no |
| ENO-008 | random value or packet number seen before, and not a plain retry | medium | yes |
| ENO-009 | CCMP packet number went back | medium | yes |
| ENO-010 | sequence numbers jump back repeatedly | low | yes |
| ENO-011 | signal level jumps repeatedly | low | yes |
| ENO-012 | many frames on one link | low | yes |
| ENO-013 | many ESP-NOW frames in total | low | yes |
| ENO-014 | deviations from the documented format | medium | no |
| ENO-015 | unknown version | low | no |
| ENO-016 | Espressif action frame that is not ESP-NOW | info | no |

Default thresholds: retry window 1 s; back steps and signal jumps count if the frames are at most 1 s apart, 3 within
10 s give a finding, a signal jump is 20 dB; 200 frames per second on one link, 400 in total. Each kind of
finding is given once per link in a period of 60 s that starts with the first finding of the link.

## Baseline

The caller supplies a list of device addresses, a list of links (sender, receiver, protection required / not stated /
unprotected accepted), or both. Without a baseline the result says `NotChecked`; it never says "known". If a link is
listed twice, the strictest entry counts. Protection findings are given if there is no baseline or if sender or
receiver is listed, so that a neighbour's devices do not fill the report; they still give ENO-005. A group address as
sender is never listed.

## Tracker

`LinkTracker<L, H>`: `L` links (sender and receiver in this direction), `H` remembered frames per link. If the table is
full, the link seen least recently is replaced; links of the baseline are only replaced by other links of the
baseline. If a frame cannot be stored, the result says so. A finding that does not fit into the caller's
buffer is counted there and does not count as given.

## Public API (sketch)

```rust,ignore
pub fn inspect_frame(bytes: &[u8], fcs: Fcs) -> Result<ActionFrame, FrameError>;
pub struct LinkTracker<const L: usize, const H: usize>;
impl LinkTracker { new(TrackerConfig); observe(&RxMeta, &[u8], &Baseline, &mut Findings<M>) -> Result<Observation, FrameError>;
                   links(); link(sender, receiver); forget(sender, receiver); clear(); stats() }
```

## Invariants

No panic on any input. No payload octet is stored, returned or printed. At most `L` links with distinct pairs.
Counters saturate. `Debug` and `Display` never print the last three octets of an address.

## Resource limits (estimates)

`(184 + 32 * H) * L + 144` octets. `LinkTracker<16, 4>`: 5,136 octets. One frame costs one walk over its elements (at
most 32) and a few walks over the table and the lists of the baseline.

## Error model

`FrameError::{Truncated { field }, UnsupportedProtocolVersion, NotAction { frame_type, subtype }}`. Everything else is
an issue or a finding.

## Dependencies / features

None at runtime. Features `alloc` and `std` exist as in the other packages and change nothing.

## Licensing rationale

Own code, MIT OR Apache-2.0. The format is described in own words. ESP-IDF source and headers are Apache-2.0. No
statement about the licence of the documentation text was found in `docs/en/COPYRIGHT.rst`, so none of it is copied.

## Threat model

Somebody nearby can send any frame with any address. They can fill the table, provoke findings, stay below the
thresholds or copy addresses from the baseline. Baseline and explicit protection requirements do not depend on
memory and are the reliable part. Hints are not.

## Acceptance cases

Each row of the classification table; every truncation; each issue; each finding with its boundary (threshold, one
below, window end); retry against repeat; restart of a device; full table with and without baseline; unprotected frame
after protected ones; duplicate baseline entries; no full address in any output; random input never panics.

## Validation status

NOT_RUN.
