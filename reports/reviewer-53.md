# reviewer-53 — embedded-sec-espnow-observation

Date: 2026-12-23. Method: reading and calculation by hand. No cargo, rustc, rustfmt, tests, examples or repository scripts
were run; no state-changing git commands. A throwaway Python script outside the repository did text replacements in the
assigned files; it did not run or check any code.

Compile errors found: 0. Compiles (estimate, not a result): high.

## Facts checked

| Fact | Result |
|---|---|
| Header offsets, Sequence Control, HT Control, flag bits | correct |
| Element: length counts OUI, type, version and body; at most 255, so 250 body octets | confirmed, ESP-IDF v6.1.1 documentation |
| Version octet; 250 octets for v1.0; 1470 octets in 6 elements for v2.0 | confirmed, same |
| CCMP header order, 8 + 8 octets around ESP-NOW content | confirmed, ESP-IDF v6.1.1 `ccmp.c` (BSD), which has a flag for ESP-NOW |
| Protected bit, Address 3 broadcast, key ID 3 | confirmed by the raw octets in figure 12 of the Nozomi paper; one capture |
| Version nibble 1 for v1.0 | confirmed, figure 10 of the paper |
| Value 2 for v2.0, "more data", protected ESP8266 frames | no public primary source found, still assumptions |

New: in figure 12, sequence number 2 has packet number 2. The packet number probably starts again with the device. A
sleeping sensor with a key can therefore give ENO-008 or ENO-009. `ccmp.c` does not check the MIC itself for ESP-NOW
frames; whether the closed library does is not known.

## Fixed

| Place | Issue | Fix |
|---|---|---|
| `src/tracker.rs`, `observe`, `report_overall` | a finding that did not fit counted as given for up to 60 s | new `give`: state is put back if `push` finds no room |
| `src/baseline.rs`, `sender` | group address as sender gave `NotChecked`: no ENO-005, possibly ENO-007 | `NotListed` if there is a baseline |
| `src/finding.rs`, `Display` | ENO-007 said "both devices", also for broadcast | text changed |
| `src/finding.rs`, `Display` | ENO-003 hid that the earlier match was only `Possible` | text says "weaker match" |
| `src/tracker.rs`, `TrackerConfig` | effect of a window of 0 was not stated | documented |
| `README.md` | missing harmless causes; `Protected` was described as proof of a key; loss of ENO-003 by a full table | added |
| specification, `docs/design.md`, notices | new source, new facts, changed behaviour | added |

Tests: 3 added in `tests/tracker.rs`, 4 unit tests extended. Now 77 (19 unit, 19 + 36 + 3 integration).

## Judged and left

- ENO-003 stays High for `Possible`: the unprotected frame itself is certain, and the evidence carries the match.
- Ordinary home network: broadcast pairing gives ENO-002 (and ENO-007 if broadcast is missing in the list of links);
  receiver switched off gives ENO-012 from 7 messages per second; sensors that sleep longer than 1 s give no ENO-010.
- `Reported::allow`, `Window::add`, `repeat_ms` 0, `L = 0`, `H = 0`, wrap at 4096, retries: correct.
- No body octet or full address in `Debug`, `Display` or errors. Test addresses are locally administered.

## Open

- The key ID is not part of the comparison of packet numbers.
- ENO-013 and ENO-016 share one period for the whole tracker; ENO-016 of a second device can be held back.
- After a clock that runs backwards, old links stay in the table longer than new ones.
- A neighbour's broadcasts give ENO-005 with medium severity every 60 s.
- Thresholds were never measured.
