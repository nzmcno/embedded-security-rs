# Specification: embedded-sec-rauc-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-68 |

## Problem

RAUC installs signed update bundles on embedded Linux devices. Its file
`system.conf` decides who may sign, which bundle formats are accepted, whether a
failed update has a way back, and whether an older bundle is accepted. Most of
the weak settings are defaults, so they do not appear in the file. The owner of
an update setup wants to know what the file allows, before devices are shipped.

Input: the bytes of `system.conf`, or of a bundle manifest (`manifest.raucm`),
from the caller's own setup, and optionally the RAUC version. Output: typed
findings with stable codes, severities and line numbers.

## Non-goals

- Reading bundles, certificates, revocation lists or signatures.
- File access, network access, changing a configuration.
- Boot loader scripts, handlers and hooks themselves.
- SWUpdate, Mender and other update tools. Their files have another format.

## Evidence of gap

Checked 2026-12-23: crates.io API queries `rauc`, `raucm`, `swupdate`, `ota
update embedded linux`, `gkeyfile`, `glib key file`, `keyfile parser`,
`system.conf`; one web search for a linter of the file. Nothing was built.
Negative search results are not proof of absence.

| Candidate | Version, licence | What it does | Missing |
|---|---|---|---|
| [`rauc`](https://crates.io/crates/rauc) | 0.2.0, MIT OR Apache-2.0, Rust 1.89 | asynchronous D-Bus client of the RAUC service (`zbus`) | does not read `system.conf`; needs `std` |
| [`caterpillar`](https://crates.io/crates/caterpillar) | 0.2.0, MIT OR Apache-2.0 | tool that finds bundles on attached devices and has RAUC install them; judged by its README and `Cargo.toml` | the same |
| [`edgehog-device-runtime`](https://crates.io/crates/edgehog-device-runtime) | 0.13.3, Apache-2.0 | device management that uses RAUC for updates; judged by its README | the same |
| [`reforge-keyfile-list`](https://crates.io/crates/reforge-keyfile-list), [`rclip-desktop-entry`](https://crates.io/crates/rclip-desktop-entry) | 0.1.0 each, MIT; MIT OR Apache-2.0 | parts of the GLib key file format | no RAUC rules |

RAUC itself refuses a file with errors, but it does not judge weak settings,
apart from a few log messages.

Decision: **CREATE**. The scope is wide enough: one file, but trust, formats,
downgrades, fallback, streaming, handlers and secrets are separate questions with
defaults that depend on the version. The manifest is included, since it uses the
same format and decides which code from the bundle runs.

## Sources

RAUC is LGPL-2.1. Its documentation and behaviour are used as facts; no code or
text was copied. Read on 2026-12-23, tag **v1.15.2**:

- `docs/reference.rst`, parts of `advanced.rst`, `using.rst`, `scenarios.rst`,
  `integration.rst`; parts of `CHANGES`; `data/rauc.service.in`.
- `src/config_file.c`, `src/manifest.c`; parts of `utils.c`, `signature.c`,
  `bundle.c`, `install.c`, `slot.c`, `artifacts.c`, `nbd.c`, `context.c`,
  `bootchooser.c`, `main.c`.
- `config_file.c` of 0.4 and of 1.0 to 1.15, and `manifest.c` of most of these,
  to find the version that introduced each key.
- Advisories GHSA-cgf3-h62j-w9vv (CVE-2020-25860, fixed in 1.5) and
  GHSA-6hj7-q844-m2hx (CVE-2026-34155, fixed in 1.15.2).

GLib 2.86.0 `gkeyfile.c` (LGPL-2.1-or-later) for the format. OpenSSL 3.5
`cms_smime.c`, `x509_vpm.c`, `v3_purp.c` (Apache-2.0) for certificate purposes.
RFC 7512 for PKCS#11 URIs.

## Format

| Case | GLib and RAUC 1.15.2 | This crate |
|---|---|---|
| Line | split at line feed, one carriage return before it removed; ends at a NUL byte; leading white space skipped | the same |
| Comment | first character `#`; `;` is none, and there are no comments behind a value | the same |
| Group | `[name]`, then only spaces and tabs; stray UTF-8 continuation bytes there are skipped | the same |
| Any other line, or a key before the first group | the whole file is refused | finding, line skipped |
| Group repeated | contents are merged | the same, and a finding |
| Key repeated | GLib gives the last value, but RAUC refuses the file, since one of the two keys is left over. Up to 1.4 not in slots without a parent | finding, the last value is judged |
| Names | exact letter case | the same |
| Key with a language, `key[de]` | dropped, or refused as unknown if it is the current language | finding, not evaluated |
| Text | UTF-8; escapes `\s \n \t \r \\`; white space at the end belongs to the value | the same |
| List | separated by `;`, `\;` for the character | the same |
| Boolean | `true`, `false`, `1`, `0`, exact letter case | the same |
| Unknown group or key | the file is refused | finding |
| Empty text | refused for some keys, like a missing key for others | the same, with a finding |

## Defaults that matter

| Setting | Default |
|---|---|
| `bundle-formats` | every format that the version knows: `plain`; `verity` from 1.5; `crypt` from 1.7 |
| `check-crl`, `allow-partial-chain`, `use-bundle-signing-time` | off |
| `check-purpose` | key usage is not checked according to the documentation. OpenSSL applies its S/MIME rule, which certificates without extended key usage pass |
| `allowed-signer-cns`, `min-bundle-version` | no limit |
| `statusfile` | inside of `data-directory`; without one, per slot |
| `efi-use-bootnext`, `activate-installed`, `install-same` | on |

Without a stated version, each finding assumes the worst version.

## Public API (sketch)

```rust,ignore
pub fn audit_config<const N: usize>(text: &[u8], version: Option<RaucVersion>) -> Findings<N>;
pub fn audit_manifest<const N: usize>(text: &[u8], version: Option<RaucVersion>) -> Findings<N>;

RaucVersion::new(major, minor, patch)
struct Finding { severity, kind, line, related, count }
```

There is no public parsed configuration.

## Finding codes

The README has the table with severities and conditions. It is the reference.

## Invariants

- No panic on any input. One pass over the text, a fixed amount of work per line,
  no recursion, no allocation. At most 24 groups of the kinds `slot.*`,
  `artifacts.*`, `log.*`, `image.*`; a text with more gets a finding of severity
  High.
- No output contains text from the input. Findings name keys by an enum.
- `len + dropped` is the number of findings.
- A key that is judged and cannot be read has a finding.

## Resource limits

See the README. Estimates, not measurements.

## Error model

No error type. Whatever cannot be read is a finding.

## Dependencies / features

None at runtime. `alloc` and `std` exist per repository skeleton and change
nothing. Dev: `proptest = "1"`. Fuzz: `libfuzzer-sys = "0.4"`.

## Licensing rationale

Own code, written from the behaviour described above. Names of keys, groups and
values are facts. MIT OR Apache-2.0.

## Threat model

- Hostile text: bounded, no panic, nothing of it is echoed.
- Leakage: paths, slot names, signer names, PINs, addresses of servers. What
  remains visible: which keys are used, on which lines, and what the findings say.
- A wrong "fine": known gaps are listed in the README. A good configuration does
  not show that the signing keys are kept safely.

## Acceptance cases

Every finding present and absent, the rows of the format table, both sides of the
version changes, repeated groups and keys, slot trees with loops, output searched
for values of the input, no panic on arbitrary bytes.

## Validation status

NOT_RUN.
