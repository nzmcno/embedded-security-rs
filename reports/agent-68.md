# Report agent-68 — rauc-config-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No repository scripts and no
state-changing git commands. Only owned paths were written. Used in the shell besides reading: downloads of
public sources, crates.io queries, `cp` and `cmp` for the licence files, Python one-off snippets and `sed` for
text edits on own files, `grep`/`awk` and one Python snippet for text checks (codes, names, line lengths, counts,
messages against the values in the redaction test).

## Decision

| Capability | Decision | Output |
|---|---|---|
| rauc-config-audit (P2) | CREATE `embedded-sec-rauc-config-audit` | crate, `specifications/rauc-config-audit.md`, `tasks/rauc-config-audit.md` |

The crates found (`rauc`, `caterpillar`, `edgehog-device-runtime`) use the RAUC service and do not read
`system.conf`; the last two were judged by their README. One web search for a linter of the file found none. The
manifest is included, since it has the same format and decides which code from the bundle runs.

## Sources read

RAUC v1.15.2 (documentation, `config_file.c`, `manifest.c`, parts of others), `config_file.c` and most
`manifest.c` of older releases, GLib 2.86.0 `gkeyfile.c`, OpenSSL 3.5 certificate purposes, two RAUC advisories.
RAUC and GLib are LGPL. Nothing was copied. The list is in the specification.

## Results that differ from what one might expect

- `bundle-formats=+verity` does not remove `plain`. The default has all formats that the version knows.
- The signature check of `plain` bundles could be bypassed twice: before 1.5 and, for bundles above 2 GiB, before
  1.15.2.
- `check-purpose=smimesign` limits little: OpenSSL lets certificates without extended key usage pass.
- An empty `allowed-signer-cns` rejects every bundle.
- `;` does not start a comment. One such line makes RAUC refuse the file.
- `jffs2` is a documented slot type, but the type list of 1.15.2 does not have it.

## Choices

- Without a version, each finding assumes the worst one.
- Values are missing, invalid or set. An invalid one always has a finding and is not taken for a default.
- Whatever makes RAUC refuse the file or every bundle is High, since such a device accepts no update.
- At most 24 groups with a name; more give a High finding.
- Severities are own values; `docs/design.md` has the reasons.

## Static self-review

All source files were re-read as a compiler would, and the expected values of the tests were traced by hand.
Every finding code occurs in a test. Fixed on the way:

1. `image.*` keys `version`, `description` and `build` were taken as known to every version; they came with 1.11.
2. A slot with a parent and a boot name counted as a slot that can be started, which could hide
   `RAUC-ONE-BOOT-SLOT`.
3. `format=crypt` in a manifest was accepted for versions before 1.7.
4. An empty `crypt-key` was reported as a key in the text.
5. Types in test helpers, three long lines, two unclear names of invented test values.

## Registry record

```json
{"id":"rauc-config-audit","priority":"P2","decision":"CREATE","evidence":["https://crates.io/crates/rauc","https://crates.io/crates/caterpillar","https://crates.io/crates/edgehog-device-runtime","https://crates.io/crates/reforge-keyfile-list","https://crates.io/crates/rclip-desktop-entry","https://github.com/rauc/rauc","https://github.com/rauc/rauc/security/advisories/GHSA-6hj7-q844-m2hx","https://github.com/rauc/rauc/security/advisories/GHSA-cgf3-h62j-w9vv"],"gap":"The crates found talk to the RAUC service; none found that reads system.conf or a manifest and judges signers, formats, downgrades and fallback with version-dependent defaults","target":"PORTABLE_NO_STD","license_review":"DONE","owner":"agent-68","repo":"https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-rauc-config-audit","dependencies":[],"status":"STATIC_REVIEWED","validation":"NOT_RUN","files":34,"tests":"22 unit, 50 integration, 4 property, 1 doc, 1 fuzz target; authored, not run"}
```

`files` counts the package only. The licences of `proptest` and `libfuzzer-sys` are taken from
`tasks/AGENT_BRIEF.md` and were not checked again.

## Open points

- Nothing was compiled or run, and nothing was compared with a real RAUC. `docs/validation.md` says how.
- Formatting was not checked with rustfmt.
- Not visible to the crate: keys, certificates, revocation lists, the boot loader, handlers, options of the command
  and of D-Bus, patches of distributions. A good configuration does not show that the signing keys are kept safely.
- The rules of 1.15.2 and GLib 2.86 are used for every version, apart from the cases in the README.
- Keys of the coming 1.16 are unknown to the crate.
- Only the form is checked for `casync`, mount and mkfs options, log events and sizes.
- Sizes in the README are estimates.
