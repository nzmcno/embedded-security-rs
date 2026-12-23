# Report agent-56 — espnow-observation

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only
owned paths were written; downloads went to the session scratchpad.

## Decision

| Capability | Decision | Output |
|---|---|---|
| espnow-observation (P2) | CREATE `embedded-sec-espnow-observation` | crate, `specifications/espnow-observation.md`, `tasks/espnow-observation.md` |

No crate that analyses ESP-NOW frames was found. A bridge to `ieee80211` was rejected: it stops at the vendor OUI and
needs Rust 1.87. The comparison is in the specification.

## Sources

The specification marks every fact as documented (D), observed by others (O), IEEE fact from an open implementation
(I) or assumption (A), with links. Main sources: the ESP-NOW chapter and `esp_now.h` of ESP-IDF, the ESP-FAQ, two
published captures (ESP-IDF issue 2833, Hackaday log 154698), a Nozomi Networks paper, `espnow-sniff`, hostap.

## Decisions the task left open

- A protected frame gets one of three guesses, never "is ESP-NOW".
- Address 3 other than broadcast is metadata, not a deviation: ESP8266 captures show the receiver there.
- A readable body with the Protected bit counts neither as protected nor as unprotected and gives ENO-014.
- For protected frames the CCMP packet number takes the place of the encrypted random value.
- "Unknown device" depends only on the caller's baseline, never on "not seen before".
- With a baseline, protection findings are limited to links with a listed device.
- Rates count retries. Otherwise the retry bit would switch the check off.

## Static self-review

Every source and test file was read again for imports, borrows, integer types, exhaustive matches, const evaluation
and Rust 1.81. Expected values of the tests were derived by hand.

Changed on the way:

1. With `H = 0`, ordinary retries would have counted as sequence steps back. Fixed, with a test.
2. The documentation of `repeat_ms` promised 60 s between equal findings. The period is shared by all findings of a
   link, so one can come earlier. Documented in the field, README and specification, with a test.
3. README: a wrong `Fcs` choice gives ENO-014 in both directions, not only for a remaining FCS.
4. Size estimates recomputed from the final fields: `(184 + 32 * H) * L + 144` octets.
5. `docs/design.md`: a claim about hidden unprotected frames was stronger than its source and was removed.
6. A finding that does not fit into `Findings` still counts as given for the period. Not changed; documented with the
   buffer size that avoids it (9).

## Unresolved issues and assumptions

- Nothing compiled, formatted or run. Most likely trouble spots: type inference in `Reader::take`, the borrow of a
  table slot while counters are changed in `LinkTracker::observe`, lifetime capture in `Baseline::entries`.
- The Wi-Fi library is closed source. Assumed: "more data" is set on all elements but the last; version 2.0 uses the
  value 2. No capture of a version 2.0 frame was found.
- Key ID 3 rests on one capture of one pair of devices.
- IEEE 802.11 itself was not read. CCMP header and robust categories come from hostap.
- Protected frames of an ESP8266 were not found. If Address 3 holds the receiver there too, they give `CannotTell`.
- All thresholds are uncalibrated. A sender whose receiver is off reaches the link limit with about 7 messages per
  second.
- A replay of a readable frame older than the last `H` transmissions is not found.
- One period per link is a memory trade-off; a reviewer may prefer one per finding kind.
- Licences of proptest and libfuzzer-sys were taken from another package's notices, not read again.
- esp32.com thread 16414 is behind a bot check and was not read.
- One tool result during research (output of a GitHub API call) ended with text styled as a system message that asked
  for another command and a wait. It was treated as data and not followed.

## Registry record

```json
{"id":"espnow-observation","priority":"P2","decision":"CREATE","evidence":["https://docs.espressif.com/projects/esp-idf/en/v6.1.1/esp32s3/api-reference/network/esp_now.html","https://github.com/espressif/esp-idf/issues/2833","https://crates.io/crates/ieee80211","https://crates.io/crates/esp-radio","https://github.com/sp4rkie/espnow-sniff"],"gap":"No crate found that analyses ESP-NOW frames for unprotected links and unknown devices","target":"PORTABLE_NO_STD","license_review":"MIT OR Apache-2.0; no code or text copied; dev and fuzz licences taken from another package's notices","owner":"agent-56","repo":"https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-espnow-observation","dependencies":[{"name":"proptest","version":"1 (dev)","license":"MIT OR Apache-2.0","optional":false},{"name":"libfuzzer-sys","version":"0.4 (fuzz only)","license":"(MIT OR Apache-2.0) AND NCSA","optional":false}],"status":"STATIC_REVIEWED","validation":"NOT_RUN","files":27,"tests":"19 unit, 55 integration (3 of them proptest), 1 fuzz target; not executed"}
```
