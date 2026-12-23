# Report agent-91 — ipsec-config-audit

Date: 2026-12-23. Phase: authoring only. Experimental: code and tests authored but not compiled or
executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.
No state-changing git commands. Only owned paths and a scratch folder were written.

## Decision

| Capability | Decision | Output |
|---|---|---|
| ipsec-config-audit (P2) | CREATE `embedded-sec-ipsec-config-audit` | crate, `specifications/ipsec-config-audit.md`, `tasks/ipsec-config-audit.md` |

`pq-doctor` 0.52.0 reads these files, but only to see whether ML-KEM is used, and it is a program
without a library. The other crates speak VICI, parse packets or implement IKE. Outside of Rust, only
a management program (Go, AGPL-3.0) was found. lib.rs was not asked. A negative search is not proof of
absence.

## Sources

docs.strongswan.org, manual pages of Debian for 5.5.1 to 6.2.0, release announcements of strongSwan,
RFC 7296, 8221, 8247, 8784, 9370, 9395. No source code, example configuration, test or script of
strongSwan, Libreswan or Openswan was opened. No text was copied. Requests used the client name
`crate-research/1.0`.

## Choices

- The caller names the format of each text. The version is optional; without it, the worst known
  default counts.
- Every algorithm in every proposal is judged, for IKE and for ESP or AH apart.
- SHA-1 for integrity is Info, for signatures Medium. Secrets in the text are Info, since two of the
  files are made for them. `docs/design.md` compares this with other packages.
- `strongswan.conf` is judged in part. One finding counts the rest.
- Published example secrets are kept as 64-bit fingerprints.

## Facts that surprised

- Before 6.2.0, a missing `remote.auth` meant any method, although the documentation said `pubkey`.
- In `ipsec.secrets`, a single selector is only compared with the name of the device itself.
- `ipsec.conf` adds default algorithms unless a `!` ends the list.
- The default proposals had 3DES and SHA-1 until 6.2.0.

## Checks made with tools (text only, no Rust tools)

- The 85 codes in `src/finding.rs` equal those in the README. Every kind is used outside of
  `finding.rs`.
- Codes that only unit tests cover, not tests of the public function by their code:
  `BRACE-IN-VALUE`, `CIPHER-BROKEN`, `GROUP-BROKEN`, `GROUP-OLD`, `HASH-IN-VALUE`, `MD5`,
  `NAME-WITH-DOT`, `NO-INTEGRITY`, `PROPOSAL-INCOMPLETE`, `SECRET-PUBLISHED`, `SHORT-TAG`. For
  `SECRET-PUBLISHED`, the unit test uses a made-up list, so the 18 real fingerprints have no test.
- No run of eight characters of the 31 values in `tests/redaction.rs` occurs in a fixed message or
  table. Each value occurs in a fixture.
- Licence files equal the root files (`cmp`).

Two scripts were run, both in the scratch folder and outside the repository: one calculated the
fingerprints, one compared the values of the redaction test. Files were written with the write and
edit tools; the licence files and `.gitignore` were copied with `cp`, which departs from the rule
"write and edit tools only".

## Static self-review

All source files were read again as compiler and reviewer, and the expected results were traced by
hand. Fixes made during review:

1. `src/swanctl.rs`: `%any` among several identities did not count as open to everybody.
2. `src/swanctl.rs`: three names in the tables had no source and were removed.
3. `src/ipsec_conf.rs`: `authby=never` hid sides that have `leftauth` or `rightauth`.
4. `src/secrets_file.rs`: a pre-shared key with one selector was silent.
5. `src/strongswan.rs`: a switch without a security meaning was removed.
6. `src/ipsec_conf.rs`: a test compared with an empty array whose type cannot be inferred.
7. `docs/design.md`: the severity of the swupdate package for revocation was wrong (Medium, not Low).
8. `README.md`: repeated sections at the top of `swanctl.conf` give no finding.

## Unresolved

1. Not documented and assumed: which value counts for a repeated setting in `ipsec.conf`; `leftauth`
   next to `authby`; the meaning of 0 for the limits against floods and for lifetimes.
2. `left` is taken as this device. If it is not, the findings about peers are about the wrong side.
3. Quoted values over several lines are reported as an open quote (High), although `ipsec.conf`
   allows them.
4. The tables need about 15 KB of stack on a 32-bit chip, by hand. Not measured.
5. `rustfmt` was not run. No independent review yet.

No weakness of strongSwan itself that seems to be unknown to the public was found.

## Record

```json
{"id":"ipsec-config-audit","priority":"P2","decision":"CREATE","evidence":["https://crates.io/crates/pq-doctor","https://crates.io/crates/strongswan","https://crates.io/crates/rustici","https://crates.io/crates/rsvici","https://crates.io/crates/ipsec-parser"],"gap":"No library found that judges the security of swanctl.conf, strongswan.conf, ipsec.conf and ipsec.secrets, without a heap and without returning secrets.","target":"PORTABLE_NO_STD","license_review":"DONE","owner":"agent-91","repo":"https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-ipsec-config-audit","dependencies":[{"name":"proptest","version":"1","license":"MIT OR Apache-2.0","optional":"dev only"},{"name":"libfuzzer-sys","version":"0.4","license":"(MIT OR Apache-2.0) AND NCSA","optional":"fuzz package only"}],"status":"STATIC_REVIEWED","validation":"NOT_RUN","files":40,"tests":"43 unit, 53 integration (5 property tests), 1 documentation example, 1 fuzz target; none run"}
```
