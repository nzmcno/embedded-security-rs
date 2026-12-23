# embedded-sec-espnow-observation

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

ESP-NOW is Espressif's connectionless protocol between ESP32 and ESP8266 devices. Its protection is off unless both
sides configure a key for each other, and nothing tells the owner which links run without it. This crate reads supplied
802.11 frames and reports:

- which links send unprotected frames,
- when a link that was protected sends an unprotected frame,
- when a device sends that is not on your list,
- frames that are repeated, damaged or unusually frequent.

It only analyses frames that you received from your own devices or are allowed to observe. It has no radio access,
sends nothing, decrypts nothing and handles no keys. Payload octets are never stored, returned or printed, only
counted.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 |

## Example

```rust,ignore
use embedded_sec_espnow_observation::{
    Baseline, ExpectedLink, Fcs, Findings, LinkProtection, LinkTracker, MacAddr, RxMeta,
    TrackerConfig,
};

const GATEWAY: MacAddr = MacAddr::new([0x02, 0, 0, 0, 0, 0x01]);
const SENSOR: MacAddr = MacAddr::new([0x02, 0, 0, 0, 0, 0x02]);
static LINKS: [ExpectedLink; 2] = [
    ExpectedLink::new(SENSOR, GATEWAY, LinkProtection::Required),
    ExpectedLink::new(GATEWAY, SENSOR, LinkProtection::Required),
];

let baseline = Baseline::new(&[], &LINKS);
let mut tracker: LinkTracker<16, 4> = LinkTracker::new(TrackerConfig::DEFAULT);
let mut findings: Findings<16> = Findings::new();

// For every received management frame:
let meta = RxMeta::new(now_ms, Fcs::Absent).with_channel(6).with_rssi(-48);
let result = tracker.observe(&meta, frame, &baseline, &mut findings);
for finding in findings.iter() { /* finding.code(), finding.severity(), finding.kind */ }
findings.clear();
```

`examples/watch_links.rs` is a complete program with synthetic frames.

## What you have to supply

- The frame from Frame Control on. Remove a radiotap header first; otherwise the frames give `NotAction`.
- `Fcs::Present` if the last 4 octets are the FCS. ESP-IDF's promiscuous callback counts the FCS in
  `rx_ctrl.sig_len`. `esp-radio` 1.0.0-rc.0 removes it. If the choice is wrong, readable frames give ENO-014: 4
  trailing octets, or a truncated element.
- A receive time in milliseconds that does not run backwards.
- Frames of one receiver per tracker. Two receivers hear the same frame twice.

A radio hears one channel at a time. Links on other channels stay invisible, and so do frames in Espressif's
long-range mode for ordinary Wi-Fi adapters.

## How certain a result is

A readable frame is certain: it follows the documented format and has no protection.

A protected frame hides its category and vendor, so nobody without the key can be certain that it is ESP-NOW. The
crate says how well it matches:

| `ProtectedGuess` | Condition |
|---|---|
| `Likely` | unicast, Address 3 broadcast, CCMP header with key ID 3, long enough |
| `Possible` | the same with another key ID |
| `CannotTell` | everything else; returned and counted in `TrackerStats::protected_unclear`, no finding |

Key ID 3 comes from one published capture of one pair of devices. The specification marks every fact as documented,
observed by others, or assumed.

**No finding does not mean that a link is safe:**

- `LinkState::Protected` says that the frames look protected. Whether they are genuine and whether the key is a good one
  cannot be seen. Espressif documents a default primary key that is used if the application sets none.
- A link that sent nothing while you listened is not in the table.
- If the application encrypts the body itself, as Espressif's `esp-now` component can, the frame still counts as
  unprotected. The crate cannot see that. Mark such links as `UnprotectedAccepted`.

## Findings

| Code | Finding | Severity | Harmless causes |
|---|---|---|---|
| ENO-001 | unprotected unicast frame | medium | body encrypted by the application |
| ENO-002 | unprotected group frame | low | by design: ESP-NOW cannot protect group frames |
| ENO-003 | link was seen protected, now unprotected | high | configuration changed on purpose; pairing without a key after a reset; the earlier frames were not ESP-NOW, see `earlier` |
| ENO-004 | baseline requires protection, frame has none | high | wrong entry in the baseline |
| ENO-005 | sender not in the baseline | high to a listed receiver, medium to a group, low otherwise | new device, neighbour |
| ENO-006 | listed sender, receiver not in the baseline | medium | new device |
| ENO-007 | listed sender, listed receiver or group address, but the link is not listed | medium | incomplete list |
| ENO-008 (hint) | random value or packet number used before, not an ordinary retry | medium | capture tool delivers frames twice; device with a key restarts or wakes from deep sleep, see below |
| ENO-009 (hint) | packet number of a protected link went back | medium | restart, deep sleep |
| ENO-010 (hint) | sequence numbers went back 3 times in 10 s | low | device restarts again and again |
| ENO-011 (hint) | signal level jumped by 20 dB or more 3 times in 10 s | low | movement, two antennas, a sender or your receiver changes channels |
| ENO-012 (hint) | more than 200 frames per second on a link | low | receiver switched off, see below |
| ENO-013 (hint) | more than 400 ESP-NOW frames per second in total | low | many devices |
| ENO-014 | deviates from the documented format | medium | FCS not removed |
| ENO-015 | version is neither 1.0 nor 2.0 | low | newer ESP-NOW version |
| ENO-016 | Espressif action frame without ESP-NOW element | info | another Espressif protocol |

The thresholds are the crate's own choice and were never measured. All are in `TrackerConfig`; a limit of 0 turns a
check off.

- Sequence numbers and signal levels are only compared if two frames of a link are at most 1 s apart, because a device
  that slept starts again with low sequence numbers.
- A sender repeats a frame that nobody acknowledges up to about 32 times. With the receiver switched off, 7 messages
  per second are about 224 frames and give ENO-012.
- In the published capture of a protected link, sequence number 2 has packet number 2 shortly after the start. So the
  packet number probably starts again with the device, and a sensor with a key that sleeps deeply can give ENO-008 or
  ENO-009 after a wake-up. A replay looks the same here. The finding is still worth a look: CCMP must not use a packet
  number twice with one key.
- Every kind of finding is given once per link in 60 s. The period starts with the first finding of the link.

## Baseline

- `devices`: addresses that may take part. `links`: allowed links, each in one direction, with
  `Required`, `Unspecified` or `UnprotectedAccepted`. Devices in `links` count as listed.
- As soon as `links` has one entry, every other link between listed devices gives ENO-007. List both directions, and
  list broadcast (`MacAddr::BROADCAST`) as receiver if a device uses it.
- Use `Required` for links that you configured with a key. That check needs no memory and works from the first frame.
- If a link is listed twice, the strictest entry counts.
- A group address as sender is never a listed device and gives ENO-005.
- Without a baseline every status is `NotChecked`. The crate then never calls a device known.
- A device has different addresses for its station and its access point interface.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved; no API uses allocation |
| `std` | no | implies `alloc` |

## Resource use (estimates, not measurements)

- `LinkTracker<L, H>`: `(184 + 32 * H) * L + 144` octets. `LinkTracker<16, 4>`: 5,136 octets.
- `Findings<M>`: `48 * M + 16` octets. `Findings<16>`: 784 octets.
- One frame gives at most 9 findings. Use `M` of 9 or more and clear the buffer after every frame. A finding that does
  not fit is counted in `Findings::dropped` and is not held back in later frames. A one-time event is lost.
- Work per frame: at most 32 elements and a few walks over the table and the lists of the baseline.

Make `L` larger than the number of links in your baseline. If the table is full, the link seen least recently is
replaced; baseline links are only replaced by other baseline links. If a frame's link cannot be stored,
`Observation::tracked` is `false`, its findings are not held back, and the checks that need memory are not done.

## Limitations

- Every address in an unprotected frame can be forged. A sender that copies a listed address gives no ENO-005; ENO-003
  or ENO-004 finds it if the link is normally protected.
- ENO-003 needs memory. Without a baseline, somebody can fill the table until a protected link is replaced; its next
  unprotected frame then gives ENO-001 only. `Required` in the baseline does not have this gap.
- Repeats are found among the last `H` transmissions of a link. A replay of an older readable frame is not found. A
  replay that also copies retry bit and sequence number within 1 s looks like an ordinary retry.
- Somebody who knows the thresholds can stay below them. The rate windows are fixed, so a burst across a boundary can
  reach twice the limit.
- Protected frames with the receiver in Address 3 give `CannotTell`. Published captures show ESP8266 devices using that
  address in unprotected frames; how their protected frames look was not found.
- Later fragments are counted, not classified.
- An ESP-NOW frame that is too damaged to have a readable element gives ENO-016, not ENO-014, and is not in the table.
- The meaning of the "more data" bit and the value 2 for version 2.0 are assumptions. If they are wrong, version 2.0
  frames give ENO-014 or ENO-015.

## Reused crates and new code

No runtime dependencies. `ieee80211` 0.5.9 parses vendor action frames up to the OUI, needs Rust 1.87 and knows no
ESP-NOW elements, so a bridge would not save anything. No crate that analyses ESP-NOW frames was found (2026-12-23);
the comparison is in `../../specifications/espnow-observation.md`. New here: parser, link table, baseline, findings.

## License

Licensed under either of MIT or Apache-2.0 at your option.
