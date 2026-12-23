# reviewer-92 — mender-config-audit, package of agent-93

Date: 2026-12-23. First independent review of `crates/embedded-sec-mender-config-audit`. Method: reading and tracing by hand.
**Nothing was compiled or run**: no cargo, rustc, rustfmt, tests, examples or scripts of the repository, no state-changing git.

| Compile errors | Wrong tests | Compiles (estimate, not a compilation result) |
|---|---|---|
| 0 found | 3 expected values that agreed with an error of the crate (relative key, `pkcs11:`, sessions of 2.3.4) | about 88 % |

| Tests (counted by text search) | Unit | Integration | of these property | Doc | Fuzz targets |
|---|---|---|---|---|---|
| before | 38 | 70 | 4 | 1 | 1 |
| now | 38 | 73 | 4 | 1 | 1 |

The author's record has 66 integration tests and names the 4 property tests separately. That is the same number. The crate still has 60 codes and 79 settings.

Sources: `mender` 2.6.1 to 5.2.1 and `mender-connect` 1.0.0 to 3.1.1 (Apache-2.0, licence read first), their change logs, docs.mender.io,
the vendor's text about CVE-2025-67903. No copyleft source and no vendored part was opened. No code, comment or table was copied.

## Fixed

Line numbers are those after the change, in `crates/embedded-sec-mender-config-audit`.

| Place | Error | Fix |
|---|---|---|
| `src/path.rs:142` | **no finding:** `pkcs11:` as `ArtifactVerifyKey(s)` or `ServerCertificate`. These take only files | accepted only for `HttpsClient.Key` and `Security.AuthPrivateKey` |
| `src/path.rs:149` | **too mild (Medium):** a key for signatures without an absolute path, or its text instead of a path | High, since the program probably does not find the key |
| `src/connect.rs:90` | **no finding:** `StopExpired` on without a limit, `mender-connect` before 3.0.0 or no version. Such sessions never end | `MENDER-SESSION-NO-LIMIT` |
| `src/client.rs:220` | **no finding:** a wrong `DeviceTier` in the fallback file, hidden by a valid one in the main file. The client checks each file | both files are checked |
| `src/client.rs:191` | known gap: a missing `RetryPollIntervalSeconds` | `MENDER-POLL-TOO-OFTEN`, Low, for 5.0.0 to 5.0.4, 5.1.0 or no version |
| `README.md` | wrong: 4.0.x also retries without a pause | corrected; 4.0.x does not use this setting to ask for updates |
| `src/client.rs:153` | too severe: 0 between retries was Medium | Low, since retries stop after a few times |
| `src/finding.rs:387`, `:423` | the messages did not say what to set, or named only half of it | they do |
| `tests/syntax.rs:11`, `src/path.rs:175` | header of a key not split as the rules want | split after `BEGIN ` |

New tests: `a_missing_interval_for_retries`, `a_refused_value_in_the_fallback_file`, `sessions_of_older_versions`; more cases in `paths` (now also for 3.5.3),
`intervals` and `severities`. Expected values without a stated version and those of the README example have the finding about retries in addition.

Documents: README (table, example, limits), design, validation, changelog; in the specification the defaults for retries and sessions.

## Checked, no error

| Subject | Result |
|---|---|
| Compiling under Rust 1.81, all of `src`, `tests`, `examples`, `fuzz` | no error found |
| JSON reader: escapes, surrogate pairs, numbers, depth, repeated names, byte order mark | as described in the specification |
| Merge: order of the files, lists as a whole, sections, conflicts, the single key in both files of 3.5 | as in the sources of both generations |
| Order in which C++ reads the settings, and what a refused value leaves out | right |
| Addresses: letter case, missing scheme, user name, IPv6, port | as in the sources |
| Remote access: defaults, `Chroot`, limits without `Enabled`, `PreserveMode`, missing `User` | right; root terminal and file transfer without limits are High |
| `DaemonLogLevel`, `DeviceTier`: values and letter case | right |
| CVE-2025-67903 | range right; the vendor only assumes it for 4.x, which the README now says |
| Panics, endless loops, work | none found; linear in the length |
| Text of the input in an output | none found |

## Open

| Subject | Why |
|---|---|
| `Chroot` in `/var/lib/mender` or a directory above it has no finding of its own | the server can then create the fallback file if it does not exist. Needs a third level in `path::directory`, and the place differs between devices |
| After a conflict or a refused `DeviceTier` in the main file, C++ uses later settings of the fallback file | the crate judges those of the main file; the cause itself is High |
| `null` inside a list of texts | an empty text for Go, a wrong type (High) for the crate |
| `registry/` and `tasks/` | not my assignment; the record has the old number of integration tests |

## Not checked

Whether Go keeps parts of the entries of `Servers` when both files have the list, the crates.io searches of the specification, versions between the
compared ones apart from single files, sizes and stack use on a device, and any behaviour of the running programs. The steps are in `docs/validation.md`.
