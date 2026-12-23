# Report agent-93 — mender-config-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No repository scripts and no
state-changing git commands. Only owned paths were written. Used in the shell besides reading: requests to public
web sites with a generic client name, `cp` and `cmp` for the licence files, `grep` and `sed -n` for text checks
(codes, line lengths, counts, messages against the values in the redaction test). Temporary files are in the
scratch folder.

## Decision

| Capability | Decision | Output |
|---|---|---|
| mender-config-audit (P2) | CREATE `embedded-sec-mender-config-audit` | crate, `specifications/mender-config-audit.md`, `tasks/mender-config-audit.md` |

No crate was found that reads or judges `mender.conf`. `mender_artifact` parses artifacts. The JSON readers without
`std` need a newer Rust than 1.81, declare none, are GPL, or hide what this crate needs. So it has its own reader.

## Sources and licences

`mender` and `mender-connect` are Apache-2.0, the documentation is CC-BY-4.0. Source and documentation were read, facts
were used, nothing was copied. The licence file was read in four versions of each program; the archives of the
other versions contain one that was not read separately. The licences of the development dependencies are taken
from `tasks/AGENT_BRIEF.md`.

## Choices

- The caller states for each file: text, absent, or not known. Defaults are judged only if both files are known
  and undamaged.
- The version decides how the text is read, since the client up to 3.5 and the one from 4.0 on differ. Without a
  version, the worse result counts.
- Known names in the wrong place have a code of their own, for example `HttpsClient.SkipVerify`.
- Severities were compared with the crates for RAUC and SWUpdate; `docs/design.md` has the reasons.
- The README begins with how to change a configuration without losing the way to update.

## Static self-review

All source files were re-read as a compiler would, and the expected values of the integration tests were traced by
hand. The 60 codes are unique, and each occurs in an expected result and in the README. Fixed on the way:

1. A method call through a stored closure borrowed `self` twice. This would not have compiled.
2. Settings inside entries of `Servers` were counted as replaced values of the fallback file.
3. `null` instead of a list was judged alike for all versions. Up to 3.5 it means "not given".
4. Two values in the redaction test had eight characters in common with messages of this crate.
5. An expected value for a short escape was wrong.
6. The size of a finding in the README was too large.

## Not checked, assumptions

- Compilation, borrow checks, lints, formatting, sizes and stack use. The numbers in the README are estimates.
- Behaviour of the programs was read, not observed. Versions between those in the specification were not read in
  full.
- Patches of distributions, and what `mender-configure`, `mender-monitor` and update modules do.
- Known inaccuracies are listed in the README, among them invalid UTF-8, empty lists next to a single key, and a
  missing `RetryPollIntervalSeconds`.
- `MENDER-CHROOT-CHECK-OLD` rests on the change log and a public commit of 3.1.1. No advisory was seen.

Compile confidence: about 75 % that the library compiles without a change, about 60 % for library and tests
together. Both are estimates, not measurements.

## Registry record

```json
{"id":"mender-config-audit","priority":"P2","decision":"CREATE","evidence":["https://crates.io/crates/mender_artifact","https://crates.io/crates/caisson","https://crates.io/crates/serde-json-core","https://crates.io/crates/jiter","https://crates.io/crates/core-json","https://crates.io/crates/picojson","https://crates.io/crates/microjson","https://docs.mender.io"],"gap":"No crate found that judges mender.conf or mender-connect.conf for servers, certificate checks, signature keys, remote terminal, file transfer and port forwarding","target":"PORTABLE_NO_STD","license_review":"DONE","owner":"agent-93","repo":"https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-mender-config-audit","dependencies":[],"status":"STATIC_REVIEWED","validation":"NOT_RUN","files":38,"tests":"38 unit, 66 integration, 4 property, 1 doc, 1 fuzz target; authored, not run"}
```
