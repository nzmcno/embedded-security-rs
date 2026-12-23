# Specification: embedded-sec-swupdate-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED by reviewer-80, the later changes of agent-89 by reviewer-87 |
| Validation | NOT_RUN |
| Owner | agent-79, then agent-89 |

## Problem

SWUpdate installs update images on embedded Linux devices. Two texts decide what
an image may do. `swupdate.cfg` on the device names keys, version limits, servers
and the web server. `sw-description` in the image lists the parts, their hashes,
scripts and boot loader variables. A missing hash, a missing version limit or a
missing second copy does not stand out in either text. The owner of an update
setup wants to know what the texts allow, before devices or images are shipped.

Input: the bytes of one of the two texts, from the caller's own setup, and what
the text does not show: whether the program was built to require signatures, of
which kind, its version, what reads the group `suricatta`, and whether the web
server is started with TLS. Output: typed findings with stable codes, severities
and line numbers.

## Non-goals

- Reading images, hashes of files, certificates, revocation lists or signatures.
- File access, network access, changing a configuration.
- Judging scripts, Lua code, own handlers or own parsers (for example for XML).
- Following links (`ref`) and includes.

## Evidence of gap

Checked 2026-12-23: crates.io API queries `swupdate`, `sw-description`,
`sw-description parser`, `libconfig`, `libconfig parser`, `software update embedded
linux`, `embedded update config audit`, `hawkbit`; one web search for a linter of
the files. Nothing was built. Negative search results are not proof of absence.

| Candidate | Version, licence | What it does | Missing |
|---|---|---|---|
| [`libconfig-rs`](https://crates.io/crates/libconfig-rs) | 4.0.1, 0BSD | reads libconfig into a tree, with serde | uses `std` and allocates; no SWUpdate rules |
| [`serde-libconfigasaurus`](https://crates.io/crates/serde-libconfigasaurus) | 0.4.0, MIT OR Apache-2.0, Rust 1.85 | the same, follows includes | uses `std` and allocates; no SWUpdate rules |
| [`serde_libconfig`](https://crates.io/crates/serde_libconfig) | 0.0.2, Apache-2.0 | serde format | uses `std`; no SWUpdate rules |
| [`libconfig`](https://crates.io/crates/libconfig) | 0.1.3 (2017), MIT | reads libconfig | uses `std`, `nom` 1; no SWUpdate rules |
| [`librustconfig`](https://crates.io/crates/librustconfig) | 0.1.1 (2020), MIT | binding to the C library; judged by its description | needs the C library |
| [`memfaultd`](https://crates.io/crates/memfaultd), [`hawkbit`](https://crates.io/crates/hawkbit) | 1.31.0; 0.8.0 | clients of update services; judged by their descriptions | do not judge the texts |

`std` use was checked in the source of the published archives of the first four:
none has `no_std`.

Outside of Rust, `swupdate -c` checks that the files of an image are there, and
SWUpdate itself refuses a signed image with a missing hash. No tool was found that
judges weak settings.

Decision: **CREATE**. The reader is written anew, because the crates found need an
allocator and return a tree that would hold tokens and keys.

## Sources

SWUpdate is GPL-2.0-only, libconfig is LGPL-2.1. **Whoever wrote or reviewed this
package did not open their source code.** Another agent, agent-86, read the source
of SWUpdate and wrote down facts in `reports/agent-86.md`: names, forms, places,
first versions and effects, in own words. The documentation is GPL-2.0-only, too,
according to the headers of two of its files that the report names. Only facts were
taken from both. Read on 2026-12-23:

- SWUpdate documentation, version **2026.12.1**, <https://sbabic.github.io/swupdate/>:
  overview, sw-description, signed images, symmetric and asymmetric encryption,
  handlers, suricatta, hawkBit setup, mongoose, boot loader interface, best
  practice, delta update. The pages about handlers and suricatta reproduce
  interface files of the program; only names of handlers were taken from them.
- Release notes from 2016.07 to 2026.12.1 on the project's release page, for the
  release that introduced a setting.
- Advisories GHSA-9r86-v62q-p96r, GHSA-68fx-rv4m-vh4r and GHSA-p837-xh6v-hmff
  (fixed in 2026.05.2); the entries CVE-2026-109399, CVE-2025-41259 and
  CVE-2026-28525 of the NVD. The advisories quote a few lines of the program.
- libconfig manual, version 1.8.3.
- U-Boot documentation, page "Boot Count Limit".
- Documentation of two integrators for settings of the section `suricatta`:
  docs.updatefactory.io (config files) and developer.technexion.com (SWUpdate
  customization).
- RFC 8259 (JSON), RFC 7512 (PKCS#11 URI).
- `reports/agent-86.md`, from the releases 2022.12, 2023.05, 2023.12, 2024.05,
  2024.12, 2025.05, 2025.12, 2026.05, 2026.05.2, 2026.12 and 2026.12.1.
- `examples/configuration/swupdate.cfg` of the tag 2026.12.1. Its header says
  CC0-1.0. Nothing was copied.

## Facts about `swupdate.cfg`

All from `reports/agent-86.md`, unless another source is named. `src/setting.rs` has
the table of names with forms, places and first versions.

| Topic | Fact |
|---|---|
| Wrong type | the value is ignored with a warning, the default stays. A number is no switch. `selinux-context` that is not text stops the start |
| Too long | texts are cut with a warning: 127 characters for connections and web server, 255 for some names, commonly 255 in `globals` |
| `globals` | must be there |
| Key for signatures | `public-key-file` and `ca-path` fill one place, `ca-path` wins. With GnuPG: `gpg-home-dir` and `gpgme-protocol`. `digest-provider` (2025.12) decides which of the two |
| Key for decryption | `aes-key-file` or `decryption-key-file` (2025.12), which wins. `decryption-key` is an option only |
| `cert-purpose` | an unknown value stops the start |
| Users | `userid` and `groupid` are read in `suricatta`, `download`, `webserver` and in groups named after an entry of `processes`; since 2026.12 `user` and `group`, too, if the number is missing or 0. An unknown name is ignored without a message. `globals` and `delta` are not read. The process for `delta` takes the user of `download` |
| Sockets | open to all local users before 2026.12, and later by default. Settings for mode (text, octal) and group for each. An invalid text stops the start. The group has to be that of `suricatta` and `webserver` if these have a user of their own (example configuration). With systemd, its unit decides |
| `progress-max-clients` | since 2026.12; missing or 0 means no limit. SWUpdate's own connections count (example configuration) |
| Certificate of the server | `nocheckcert` for hawkBit, ThingsBoard, `gservice`, `download`, `delta`; `strictssl` for servers written in Lua. Neither is read in the place of the other |
| Groups `hawkbit`, `wfx` (2025.05) | read after `suricatta`, their values win. Since 2024.12, `hawkbit` without `nocheckcert` turns the check on again |
| Lua modules | get all values of the group, so own names are possible |
| Token when images are loaded | sent by default, `usetokentodwl = false` prevents it. hawkBit itself checks the token (example configuration) |
| `confirm` (Mender), `pstate` (wfx) | fix the result of the last update |
| `usessl` | does not turn TLS on or off |
| TLS of the web server | only an option turns it on. `ssl_certificate` and `ssl_certificate_key` name files |
| Password of the web server | half of the settings, or a file that cannot be opened: everybody gets in before 2026.12, nobody since |
| Two web servers since 2026.12 | the one with libwebsockets reads only `document_root`, `listening_ports`, `run-postupdate`, both certificates and `timeout`. It has no login and no check of the origin |
| `loglevel` | addresses from 4 on, headers from 5 on. `verbose = true` sets the highest level |
| `retrywait` | text with a number; `download` took a number in 2023.05 and 2023.12 |
| `update-types` | the second entry with the same name is ignored |

Not answered by these sources: names of own modules, releases before 2022.12, the
form of `max_download_speed` for wfx, all values of `server`.

## Format

| Case | Documentation | This crate |
|---|---|---|
| Assignment | `:` or `=` | the same |
| End of a setting | `;`, optional | the same, and `,` |
| Group, array, list | `{ }`, `[ ]`, `( )` | the same; nesting is checked |
| Comments | `#`, `//`, `/* */`, not in strings | the same |
| Strings | escapes `\\ \" \f \n \r \a \b \v \t \xHH`; adjacent strings are joined, also across comments | the same; another escape gives a finding |
| Integers | decimal, `0x`, `0b`, `0o`, `0q`, suffix `L` | the same; values above 64 bits count as the largest |
| Booleans | `true`, `false`, any letter case | the same |
| Names | letters, digits, `-`, `_`, `*`; case matters | the same. The manual of libconfig forbids a dot, examples of SWUpdate have one: finding |
| Name given twice | refused | finding; of two values the last one is judged, of two groups both |
| `@include` | in `sw-description` not allowed | finding, not followed |
| JSON | `sw-description` only | chosen if the text starts with `{`; comments and a last comma give a finding |

## Public API (sketch)

```rust,ignore
pub fn audit_config<const N: usize>(text: &[u8], setup: Setup) -> Findings<N>;
pub fn audit_description<const N: usize>(text: &[u8], setup: Setup) -> Findings<N>;

Setup::new(Signatures::Cms)
    .with_version(SwupdateVersion::new(2026, 12, 1))
    .with_server(UpdateServer::Hawkbit) // default: Unknown
    .with_web_tls()                     // default: no TLS
enum Signatures { Unknown, NotRequired, Required, Rsa, Cms, Gpg }
enum UpdateServer { Unknown, Hawkbit, Lua }
struct Finding { severity, kind, line, related, count }
```

There is no public parsed configuration.

## Rules about protections

- A setting counts as a protection only where SWUpdate reads it, with the right
  type, and if the stated version knows it. Without a version, settings since
  2025.12 or 2026.12 that protect do not count.
- What the file cannot show is stated by the caller. Without a statement, the unsafe
  case holds.
- A known name in a place where it is not read has a finding of its own. An unknown
  name is Medium in every group, also where a Lua module may read it, because it can
  be a protection with a wrong letter.

## Rules about hashes

The documentation says: with signed images, each part needs `sha256`; if one has
none, the program refuses the image before it installs anything. Files that are
not part of an image have no hash, so handlers without a file need none. Parts of
a `delta` update that are downloaded are checked against hashes in a header, and
this header is a file of the image with its own `sha256`. An `embedded-script` is
covered by the signature of the description itself.

| Case | Finding |
|---|---|
| Entry of `images`, `files`, `scripts` or of a list with an unknown name has a file and no `sha256` | High; Medium if signatures are not required, since a hash without a signature stops errors, not attackers |
| `sha256` is not 64 hexadecimal digits | the same |
| `sha256` only inside of `properties` | counts as missing |
| `sha256` is a link, or a variable of the build system | not judged, with a finding |

## Finding codes

The README has the table with severities and conditions. It is the reference.

## Invariants

- No panic on any input. No recursion, no allocation.
- Every group is judged, for all boards and modes. None is selected.
- No output contains text from the input. Findings name settings by an enum.
- `len + dropped` is the number of findings.
- A setting that is judged and cannot be read has a finding.

## Resource limits

| Limit | Value | When reached |
|---|---|---|
| Nesting | 16 levels below the top | High, deeper parts are not evaluated |
| Names compared for repetition | 128 in all groups that are open at one time | Medium |
| Copies compared for equal targets | the first 4 different ones in each collection | README |
| Programs of `processes`, and groups with an unknown name | the first 16 of each are compared | the rest counts as root, and as unknown |

Work is linear in the length of the text, with constant factors for these limits.

## Error model

No error type. Whatever cannot be read is a finding.

## Dependencies / features

None at runtime. `alloc` and `std` exist per repository skeleton and change
nothing. Dev: `proptest = "1"`. Fuzz: `libfuzzer-sys = "0.4"`.

## Licensing rationale

Own code, written from documentation and from a report that holds facts only. Names
of settings and values are facts. No example or text of the documentation
(GPL-2.0-only) or of the example configuration (CC0-1.0) was copied. MIT OR
Apache-2.0.

## Threat model

- Hostile text: bounded, no panic, nothing of it is echoed.
- Leakage: paths, addresses, names, tokens, keys, passwords. What remains visible:
  which settings are used, on which lines, and what the findings say.
- A wrong "fine": known gaps are listed in the README.

## Acceptance cases

Every finding present and absent, the rows of the format table, both sides of the
version changes, nesting at and above the limit, equal results for libconfig and
JSON, output searched for values of the input, no panic on arbitrary bytes.

## Validation status

NOT_RUN.
