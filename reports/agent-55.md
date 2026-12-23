# Report agent-55 — wmbus-metadata

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No repository scripts and no
state-changing git commands. Only owned paths were written. Used in the
shell besides reading: downloads of public documents and crate sources, a Python one-liner that filtered
crates.io JSON, `python3 --version`, and `sed`/`perl` text edits on own files.

## Decision

| Capability | Decision | Output |
|---|---|---|
| wmbus-metadata (P2) | CREATE `embedded-sec-wmbus-metadata` | crate, `specifications/wmbus-metadata.md`, `tasks/wmbus-metadata.md` |

`mbus-kit` 0.5.0 (asked for by the coordinator): MIT OR Apache-2.0 with both licence files, `no_std`
without allocation, Rust 1.85. It exposes security mode, configuration field and authentication layer. It
does not judge them, keeps no state between frames and does not redact addresses. So it is not a REUSE.
The specification has the comparison with this and the other crates.

## Sources read

- OMS Specification Vol. 2 issue 5.0.1; issue 4.1.2 §6.2; parts of 4.0.2 and 3.0.1; Annex E release B 2.0.3.
- BSI TR-03109-1 version 1.1, §3.3.4 to §3.3.5.
- C. Brunschwiler, "Wireless M-Bus Security" (Compass Security, 2013), parts.
- CRC catalogue; RFC 5246 §6.2.1; contents pages of prEN 13757-7:2023.
- Sources of `mbus-kit` and the `m-bus-*` crates for comparison. No GPL code.

## Results that differ from what one might expect

- OMS still allows mode 5 without authentication (profile A), but announces its deprecation.
- The access number counts only synchronous transmissions and starts at random. A lower or repeated value is
  often normal. Only the same number in two synchronous frames with other content gives a finding.
- There is no standard status bit for tampering.
- DLMS and SML can encrypt inside the application protocol. Mode 0 does not prove clear text there.
- The text of TR-03109-1 that was read names no Wireless M-Bus security mode.

## Choices

- What cannot be judged is `Protection::Unknown` with a reason and a finding.
- Wrong CRC, or CRCs present although stated as removed: nothing of the frame is reported.
- Mode 10 only in the variant that OMS requires. Modes 1, 8 and 9 are not judged.
- The tracker never evicts, and says when it is full.
- Severities, the order of protection levels and the limit of 16 frames are own values.

## Static self-review

All source and test files were read as a compiler would, and the expected values of the tests were traced by
hand. Every finding code occurs in a test. Fixed on the way:

1. DLMS, SML and security transfer data with mode 0 was called clear. Now `ApplicationProtectionNotJudged`.
2. Mode 7 without any data gave `AuthenticationLayerIncomplete`. Now no finding.
3. The CI table had C1 in the wrong direction.
4. The longest format A frame is 290 bytes, not 291.
5. Integer type of the fingerprint start value stated explicitly.
6. Five finding codes had no test.

## Registry record

```json
{"id":"wmbus-metadata","priority":"P2","decision":"CREATE","evidence":["https://crates.io/crates/mbus-kit","https://github.com/hupe1980/mbus-kit","https://crates.io/crates/m-bus-oms-rules","https://github.com/maebli/m-bus-parser","https://crates.io/crates/wireless-mbus-link-layer","https://oms-group.org/en/specification/","https://oms-group.org/wp-content/uploads/2024/10/OMS-Spec_Vol2_Primary_v501_01.pdf","https://oms-group.org/wp-content/uploads/2025/07/OMS-Spec_Vol2_AnnexE_B203.pdf","https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR03109/TR03109-1.pdf?__blob=publicationFile&v=4","https://media.blackhat.com/us-13/US-13-Brunschwiler-Energy-Fraud-and-Orchestrated-Blackouts-Issues-with-Wireless-Metering-Protocols-WP.pdf","https://reveng.sourceforge.io/crc-catalogue/16.htm"],"gap":"Existing crates decode Wireless M-Bus or check OMS conformity; none found that judges the protection of a telegram without a key, compares it over time in fixed memory and redacts meter addresses","target":"PORTABLE_NO_STD","license_review":"No runtime dependency by default; optional hmac, sha2, zeroize (MIT OR Apache-2.0), transitive subtle BSD-3-Clause and generic-array MIT, licences taken from earlier reviews in this repository","owner":"agent-55","repo":"https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-wmbus-metadata","dependencies":[{"name":"hmac","version":"0.12","license":"MIT OR Apache-2.0","optional":true},{"name":"sha2","version":"0.10","license":"MIT OR Apache-2.0","optional":true},{"name":"zeroize","version":">=1.6, <1.9","license":"Apache-2.0 OR MIT","optional":true}],"status":"STATIC_REVIEWED","validation":"NOT_RUN","files":32,"tests":"36 unit, 48 integration, 4 property, 1 doc, 1 fuzz target; authored, not run"}
```

`files` counts the package only.

## Open points

- Nothing was compiled or run. No real telegram was available. The example telegrams in OMS Annex N were not
  compared; `docs/validation.md` says how to do it by hand.
- Not read: the bodies of EN 13757-3, -4 and -7 (paid) and BSI TR-03109-3. A version 2.0 of TR-03109-1 exists;
  only its title was seen.
- Second-hand: frame format B, extended link layer with session number (CI 8D, 8F), CI 69 to 6B, 73, 78, 79,
  7B and A0 to B7, names of modes 1, 8 and 9.
- Assumed: in mode 4, 15 blocks mean "all", as in modes 5 and 7.
- Not checked by the crate: authentication codes, and the payload CRC of the extended link layer.
- Test frames and parser share one understanding of format B, so an error there would not show.
- Tests with frames without CRCs assume that no CRC of format B fits by chance (1 in 65536 each).
- Forged frames can raise findings or the expected level of a meter.
- Sizes in the README are estimates for 32-bit targets.
