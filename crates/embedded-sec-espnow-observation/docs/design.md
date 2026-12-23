# Design

The specification `../../../specifications/espnow-observation.md` has the frame format, the sources with their degree
of certainty, the comparison with other crates and the table of findings. This file explains the decisions.

## Modules

| Module | Content |
|---|---|
| `frame` | `inspect_frame`, classification, no state |
| `issues` | set of deviations from the documented format |
| `baseline` | expected devices and links, borrowed from the caller |
| `tracker` | table of links, comparisons between frames, suppression |
| `finding` | finding kinds, severity, output buffer |
| `mac`, `error` | address with shortened output, error type |

## Protected frames

Category, OUI and random value of a protected frame are encrypted. Two simple answers would be wrong: "ESP-NOW" would
turn ordinary protected management frames into ESP-NOW links, and "unknown" would make ENO-003 impossible. The guess
has three levels, and every finding that rests on it carries the level.

Address 3 separates the two kinds: stations and access points put the BSSID there, ESP-NOW is documented with
broadcast. Category 127 is not a robust category in hostap, so ordinary management frame protection should leave
vendor action frames readable. That does not help with a single protected frame, whose category cannot be read, so the
guess rests on Address 3, the CCMP header and the length.

## Readable body with the Protected bit

The octets `7f 18 fe 34` cannot start a CCMP header, whose third octet is 0. Such a frame was decrypted by the capture
tool, or its bit is wrong. It is reported as ENO-014 and counts neither as protected nor as unprotected. Counting it as
protected would let a sender hide an unprotected link by setting one bit.

## Order of the work for one frame

1. Parse. Errors are counted and returned.
2. Frames that are not ESP-NOW, or unclear, are counted and returned. They never create a link.
3. Total rate, deviations, version, baseline.
4. Find or create the link.
5. Protection, using what was known **before** this frame.
6. Update the link; rate, signal, repeat, packet number, sequence number.
7. Suppression, then output.

## Repeats

The random value is constant in retries and changes between transmissions. For protected frames it is encrypted, so the
CCMP packet number takes its place. A frame with a known value is an ordinary retry if it has the retry bit, the same
sequence number and is at most `retry_window_ms` old. Everything else is ENO-008.

Known values do not update the last packet number and sequence number. Otherwise the next genuine frame would be
compared with the repeated one.

The key ID is not compared: packet numbers of two keys on one link are treated as one series. Only one key per link is
documented for ESP-NOW.

## Sequence numbers

A step of 0 or of more than 2048 (of 4096) counts as a step back. One restart gives one step back, so 3 within 10 s are
needed. A retry with the same number is never a step back, also if its first frame is no longer remembered. The two
frames must be at most 1 s apart, because devices that sleep start again at a low number. Unicast and broadcast have
separate counters in the published capture; they are separate links here.

## Baseline and table

- Unknown senders are reported from the baseline alone, not from "not seen before". A new entry in a table that anybody
  can fill proves nothing.
- Links inside the baseline are only replaced by other links inside the baseline. For group receivers only broadcast is
  kept in this way when there is no list of links, because other group addresses can be made up.
- Protection findings need a listed sender or receiver if there is a baseline. A neighbour's devices give ENO-005 only.
- Findings of links that are not in the table are never held back, because there is no place to remember them. A flood
  can fill `Findings`; `dropped` counts that.

## Suppression

One period per link, not one per finding kind, to save memory. The effect is that a finding can come again before
`repeat_ms` has passed. ENO-014 is given again within the period if it has a deviation that was not reported yet.
ENO-013 and ENO-016 belong to no link and have one period for the whole tracker.

A finding that does not fit into `Findings` does not count as given. Otherwise a small buffer would hide a lasting
problem, such as an unprotected link, for a whole period.

## Memory per link (64-bit estimate)

| Part | Octets |
|---|---|
| `Link` | 48 |
| history | 32 per entry |
| index | 8 |
| last sequence number, packet number, signal level | 24 + 16 + 24 |
| three windows | 48 |
| suppression | 16 |

Sum: `184 + 32 * H`. Tracker without links: thresholds 64, total rate 16, suppression 16, counters 48, together 144.

## Not included

- Bridge to `ieee80211`: see the specification.
- Decoding of the body, for example the header of Espressif's `esp-now` component.
- Key ID and packet number as proof of a certain ESP-IDF version: nothing is documented.

## Open questions

- How do protected version 2.0 frames and protected frames of an ESP8266 look on the air?
- Does the packet number start again after a restart with the same key? One published capture suggests it: packet number
  2 at sequence number 2.
- Which thresholds fit real networks?
