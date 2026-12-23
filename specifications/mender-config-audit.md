# Specification: embedded-sec-mender-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-93 |

## Problem

The Mender client installs updates on embedded Linux devices. `mender.conf`
decides which server it trusts, whether the connection is checked, and whether
updates need a signature. `mender-connect.conf` decides who gets a terminal, which
files can be read and written from the server, and whether ports are forwarded.
Many weak settings are defaults, so they do not appear in the text. Both
files have a fallback in `/var/lib/mender/` that fills in what is missing.

Input: the bytes of the main file and of the fallback file, or the statement that
a file is absent or was not supplied, and optionally the version of the program.
Output: typed findings with stable codes, severities, file and line.

## Non-goals

- File access, network access, changing a configuration.
- Mender Artifacts, keys and certificates themselves, permissions of files.
- Command-line options, environment variables (proxies, other directories),
  `mender-configure`, `mender-monitor`, the server.
- RAUC and SWUpdate. They have their own packages.

## Evidence of gap

Checked 2026-12-23 with crates.io API queries: `mender`, `mender-config`,
`mender-connect`, `mender-client`, `mender artifact`, `ota config audit`; one web
search for a linter of `mender.conf`. Nothing was built. Negative search results are
not proof of absence.

| Candidate | Version, licence | What it does | Missing |
|---|---|---|---|
| [`mender_artifact`](https://crates.io/crates/mender_artifact) | 0.1.3 | parser of Mender Artifacts | does not read the configuration |
| [`caisson`](https://crates.io/crates/caisson) | 0.1.0 | offline updater for Docker | another subject |
| [`serde-json-core`](https://crates.io/crates/serde-json-core) | 0.7.0, MIT OR Apache-2.0, Rust 1.87 | typed JSON without `std` | newer Rust than 1.81; hides repeated keys |
| [`jiter`](https://crates.io/crates/jiter) | 0.21.0, MIT, Rust 1.88 | JSON iterator | newer Rust, `std` |
| [`core-json`](https://crates.io/crates/core-json) | 0.4.0, MIT, Rust 1.89 | JSON without `std` | newer Rust |
| [`picojson`](https://crates.io/crates/picojson) | 0.3.0, Apache-2.0 | pull parser without `std` | declares no Rust version; no line numbers seen |
| [`microjson`](https://crates.io/crates/microjson) | 0.1.6, GPL-3.0-only | small JSON reader | licence |

Mender checks a few settings itself, such as two kinds of server lists at once. It
does not judge weak ones.

Decision: **CREATE**, with an own JSON reader. This crate needs the line of each
name, repeated names, names in another letter case, and the text up to an error.

## Sources

Read 2026-12-23. The programs are Apache-2.0, the documentation is CC-BY-4.0. Used
as facts; no code or text was copied.

- https://github.com/mendersoftware/mender: how the configuration is read, checked
  and used in 2.6.1, 3.0.0, 3.2.1, 3.4.0, 3.5.3, 4.0.0, 4.0.7, 5.0.0, 5.0.6, 5.1.1
  and 5.2.1. Single files of 5.0.4, 5.0.5 and 5.1.0.
- https://github.com/mendersoftware/mender-connect: the same for 1.0.0, 1.2.1,
  2.0.2, 2.1.2, 2.2.1, 2.3.4, 3.0.1 and 3.1.1. The configuration of 1.0.3, 1.1.0,
  1.1.1 and 1.2.0.
- https://docs.mender.io: configuration options, polling intervals, signatures,
  terminal, file transfer, port forwarding, release notes.
- [CVE-2025-67903](https://nvd.nist.gov/vuln/detail/CVE-2025-67903).
- RFC 8259 for JSON, RFC 7512 for PKCS#11 URIs.

The licence was read in 3.5.3, 4.0.7, 5.0.6 and 5.2.1 of `mender`, and in 1.2.1,
2.1.0, 2.3.4 and 3.1.1 of `mender-connect`. The archives of the other versions
contain a licence file that was not read separately.

## How the programs read the text

| Case | `mender` up to 3.5.3, all `mender-connect` | `mender` from 4.0.0 on | This crate |
|---|---|---|---|
| Letter case of names | ignored; `U+017F` is `s`, `U+212A` is `k` | ignored for ASCII | the same, and a finding for the two letters |
| Unknown name | ignored | ignored | finding |
| Name repeated | last value wins, objects are merged | last value wins, also for objects | the same, and a finding |
| Wrong type | the program refuses the file | the setting is ignored; a list becomes empty | finding |
| `1800.0` for a number | wrong type | accepted | the same |
| `null` | no change; a list becomes empty | as if missing; a list becomes empty | the same, no finding |
| Damaged JSON | the program does not start | the file is not used | finding; the part before the error is judged |
| Byte order mark | damaged | skipped | the same, and a finding |
| Invalid UTF-8, half a surrogate pair | replaced | damaged | damaged |

The fallback file is read first, then the main file. A setting in the main file
wins. Lists are replaced as a whole, sections are merged.

| Both given | Result |
|---|---|
| `ArtifactVerifyKey` and `ArtifactVerifyKeys` in one file, or the list in the fallback and the single key in the main file | refused up to 3.5; from 4.0 on, the rest of the file is not read |
| `ArtifactVerifyKey` in both files | refused by 3.5 |
| `ServerURL` and `Servers` | refused up to 3.5; from 4.0 on as in the first row |

## Defaults that matter

| Setting | Default |
|---|---|
| Artifact key | none: signed and unsigned artifacts are installed |
| `SkipVerify` | off |
| `UpdatePollIntervalSeconds` | 1800 |
| `RetryPollIntervalSeconds` | 300; no pause in 5.0.0 to 5.0.4 and 5.1.0 |
| Terminal, file transfer, port forwarding | on |
| `Sessions.StopExpired` | off before 3.0.0, and no limit if only this is on; since then on, with 600 s without activity |
| `Limits.Enabled` | off: every file of the device can be read and written |
| `User` | none: `mender-connect` does not start |

Without a stated version, each finding assumes the worst version.

## Public API (sketch)

```rust,ignore
pub enum Source<'a> { Text(&'a [u8]), Absent, NotSupplied }

pub fn audit_client<const N: usize>(main: Source, fallback: Source, version: Option<Version>) -> Findings<N>;
pub fn audit_connect<const N: usize>(main: Source, fallback: Source, version: Option<Version>) -> Findings<N>;

struct Finding { severity, kind, file, line, related, count }
```

There is no public parsed configuration. Defaults are judged only if both files are
known and undamaged. Otherwise there is a finding that says so.

## Finding codes

The README has the table with severities and conditions. It is the reference.

## Invariants

- No panic on any input. No recursion, no allocation, at most 256 KiB of text and 16
  levels per file. Whatever exceeds this gets a finding of severity High.
- No output contains text from the input. Findings name settings by an enum.
- `len + dropped` is the number of findings.
- One finding of severity High for one cause. Several servers without TLS are one
  finding with a count.

## Resource limits

See the README. Estimates, not measurements.

## Error model

No error type. Whatever cannot be read is a finding.

## Dependencies / features

None at runtime. `alloc` and `std` exist per repository skeleton and change
nothing. Dev: `proptest = "1"`. Fuzz: `libfuzzer-sys = "0.4"`.

## Licensing rationale

Own code, written from the behaviour described above. Names of settings and values
are facts. MIT OR Apache-2.0.

## Threat model

- Hostile text: bounded, no panic, nothing of it is echoed.
- Leakage: tokens, PINs, private keys, addresses, paths. What remains visible: which
  settings are used, on which lines, and what the findings say.
- A wrong "fine": known gaps are listed in the README. A good configuration does not
  show that keys and the server are kept safely.

## Acceptance cases

Every finding present and absent, the rows of the tables above, both sides of the
version changes, escaped and repeated names, the merge of both files, output
searched for values of the input, no panic on arbitrary bytes.

## Validation status

NOT_RUN.
