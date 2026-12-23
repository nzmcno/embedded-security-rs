# reviewer-69 — rauc-config-audit

Date: 2026-12-23. Method: reading and tracing by hand. No cargo, rustc, rustfmt, tests, examples or scripts were run; no
state-changing git commands. The compile statement is an **estimate**.

| Package | Scope | Compile errors | Logic errors fixed | Compiles (estimate) |
|---|---|---|---|---|
| embedded-sec-rauc-config-audit | all, and `specifications/rauc-config-audit.md` | 0 found | 5 | high |

## Licence

RAUC and GLib are LGPL-2.1. I read both sides: the crate, and `config_file.c`, `manifest.c`, `signature.c`, `bundle.c`,
`slot.c`, `install.c`, `gkeyfile.c`. **Nothing looks copied or translated, so nothing was rewritten.** Shared are facts: names
of groups, keys and values, their rules and first versions. Structure, comments and messages are the crate's own.

This is a comparison by reading, not a text search by a tool, and not legal advice.

## Fixed

1. `src/document.rs`, `store`: a repeated key was Medium, "replaces another value", and silent for equal values. RAUC takes
   each known key out of the group and refuses the file if one is left (`check_remaining_keys`). GLib removes only one of
   two equal keys. So the file is refused, also for equal values. Checked in five versions of GLib from 2.56.4 to 2.86.0.
   Now High. Slots before 1.5 stay Medium, and only for different values.
2. `src/config.rs`, `is_limiting_purpose`: `check-purpose=any` was Low and `sslclient` Medium, although `any` accepts every
   certificate that `sslclient` accepts. Now `RAUC-PURPOSE-UNSUITABLE`, Medium.
3. `src/slots.rs`, `bootnames`: `rootfs.0` with a boot name, `rootfs.1` without one and `rescue.0` with one was silent. RAUC
   can write the update to `rootfs.1`, which is never started. Now `RAUC-ONE-SLOT-IN-CLASS`, Medium in this case.
4. `src/document.rs`, `read_line`: `key[de]=x` before the first group was Medium. GLib refuses the file. Now `RAUC-SYNTAX`,
   High.
5. `src/text.rs`, `parse_group`: GLib skips stray bytes 0x80 to 0xBF behind `[system]`. The crate refused the line and counted
   the keys below for the group before.
6. README, specification, `docs/design.md`: the statements about the points above; repeated keys of slots up to 1.4;
   `check-crl` together with `use-bundle-signing-time` or `allow-partial-chain`; four more limits.
   `src/finding.rs`: three messages.

Tests were added for 1 to 5. Changed expectations: `tests/syntax.rs` (`groups`, `keys`), `tests/typical.rs` (`example`),
`tests/trust.rs` (`purposes`), `src/finding.rs` (`messages`).

## Checked, no error found

- `bundle-formats`: separators, `+` and `-`, mixed and empty lists, defaults for 1.4, 1.5 and 1.7.
- GHSA-6hj7-q844-m2hx is CVE-2026-34155 (before 1.15.2, `plain` above 2 GiB). GHSA-cgf3-h62j-w9vv is CVE-2020-25860 (up to 1.4).
- Purpose names, `codesign-rauc` from 1.12, exact comparison of `allowed-signer-cns`, an empty list rejects everything.
- `min-bundle-version`: parser, `0-rc1`, bundles without a version.
- First versions of keys, groups, repository types, slot types and headers.
- Parents, loops, boot names, `boot-emmc`, region keys, artifacts, logs, manifest rules.
- `State::Invalid`: each one has a finding of its own.
- Capacity 0, empty text, no final line feed, long lines. No finding, `Debug` or `Display` carries input text.
- Expected results of the integration tests, by hand. The README table of typical configurations.

## Open

1. `src/document.rs`, `store`: up to 1.4, RAUC refuses unknown and repeated keys in a slot **with** a parent. The crate reports
   Medium, or nothing for equal values. Documented. The parent may stand below the key, so a fix needs a second pass.
2. `src/slots.rs`: silent for several slots of one class without parent and boot name (`data.0`, `data.1`), and for extra
   slots without a boot name if two others have one. RAUC may write to any that is not in use. Documented.
3. `src/slots.rs`: with more than 24 groups, `RAUC-PARENT-MISSING` or `RAUC-ONE-BOOT-SLOT` can be wrong.
   `RAUC-TOO-MANY-GROUPS`, High, is there in this case. Documented.
4. `src/manifest.rs`: bad escapes in `hooks`, `convert`, `converted` and `adaptive` are `RAUC-VALUE-INVALID`, High. RAUC
   ignores such a list. The finding is too strict, not silent.
5. `src/key.rs`: the manifest group `[keyring]`, accepted up to 1.5, is reported as unknown. Documented.
6. `src/config.rs`: `min-bundle-version=0.0.1` gives no finding, although it hardly limits anything. Documented.

## Not checked

- The behaviour of a real RAUC. `docs/validation.md` has steps for it, now also for repeated keys.
- Sizes and stack use. The numbers in the README look plausible.
- The candidates on crates.io in the specification.
- Patches of distributions, and versions of GLib and OpenSSL other than those named.
