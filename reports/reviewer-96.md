# reviewer-96 — rsyncd-config-audit, package of agent-97

Date: 2026-12-23. First independent review of `crates/embedded-sec-rsyncd-config-audit`. Method: reading and tracing by hand.
**Nothing was compiled or run**: no cargo, rustc, rustfmt, tests, examples or scripts of the repository, no state-changing git.

| Compile errors | Wrong tests | Compiles (estimate, not a compilation result) |
|---|---|---|
| 0 found | 0 against the old code; 3 expected values followed errors of the crate (`*.*` as everybody, `0/0` and similar entries as narrow, a loopback address behind a tunnel as a limit) | about 88 %, after changes in nine source files |

| Tests (counted by text search) | Unit | Integration | of these property | Doc | Fuzz targets |
|---|---|---|---|---|---|
| before | 43 | 46 | 5 | 1 | 1 |
| now | 44 | 49 | 5 | 1 | 1 |

Codes: 63 before, 64 now.

Sources: manual page rsyncd.conf(5) of 3.0.0, 3.0.9, 3.1.0, 3.1.3, 3.2.0, 3.2.3, 3.2.7, 3.2.8, 3.4.4, 3.5.0 to 3.5.2, parts of rsync(1), rsync-ssl(1),
release notes, security page, `SECURITY.md`, advisories. The source code, tests and patches of rsync were not opened. No text was copied.

**Breach of an instruction:** three small scripts for searching the downloaded texts were created with here-documents, and one text file by redirection,
instead of the write tool. They lie only in the scratch folder. All files of the repository were changed with the edit and write tools.

## Fixed

Line numbers are those after the change, in `crates/embedded-sec-rsyncd-config-audit`.

| Place | Error | Fix |
|---|---|---|
| `src/hosts.rs:36` | **too mild:** `hosts deny = *.*` counted as everybody, so an open module could be `RSY-MODULE-OFF` or limited. Names without a dot do not fit | only `*` is everybody |
| `src/hosts.rs:70`, `:127` | **too mild:** `0/0`, masks with gaps, `nas*` and `192.168.1.*` in `hosts allow` counted as a narrow list | very large; never everybody for `hosts deny` |
| `src/hosts.rs:91` | **too mild:** IPv6 ranges that contain all IPv4 addresses, such as `::/64`, counted as narrow | very large |
| `src/hosts.rs:116` | **too mild:** `127.0.0.1` next to an unreadable entry was "only this machine" | not any more |
| `src/judge.rs:134`, `:239` | **too mild:** `address = 127.0.0.1` with `proxy protocol`, or a loopback address with `Reach::Tunnel`, lowered open writing to Medium. With `proxy protocol` it also hid the missing list of hosts and encryption | not a limit in these cases |
| `src/users.rs:75`, `:104`, `src/judge.rs:392` | **too mild:** without the fix for CVE-2026-70463 a list with a comma at the start is split at blanks too. `, ann lee:deny` was `RSY-MODULE-OFF` | both readings, the weaker counts; new code `RSY-USER-RULE-SPLIT`, Medium |
| `src/judge.rs:408` | **too mild:** `auth digest = sha256` hid `RSY-LOGIN-DIGEST` for an unknown version | Low |
| `src/place.rs:103` | **too mild:** a secrets file or command below `/home/%RSYNC_USER_NAME%` was not noticed | a name with a variable fits every name |
| `src/reader.rs:216` | **too mild:** a setting of the daemon that stands twice, in two parts, had no finding | `RSY-SETTING-REPEATED` |
| `src/text.rs:179` | marks for the direction of text (U+2066 to U+2069) and U+2060 were not seen | `RSY-LINE-UNCLEAR` |
| `src/judge.rs:312` | **false alarm (Medium):** names next to `*` in `hosts deny` | left out |
| `src/commands.rs:50` | **false alarm (High):** `%RSYNC_PID%`, `%RSYNC_MODULE_NAME%` and other values that clients do not influence | left out; the path only without a variable, the address only without `proxy protocol` |
| `README.md`, steps 3, 4, 9, 10 | **advice that can lock out or lose files:** the update refuses connections (`proxy protocol` without its list, commands with blanks in values, unknown names in `hosts deny`, links of other users); `delete` also stops `--remove-source-files` and does not stop overwriting; `auth digest` is not in 3.2.8 | said in the steps |
| `README.md`, resources | worst case "a billion steps, mostly for comparing users" | a few billion, three places named |

New tests: `old_versions_split_names` in `users`; `old_versions_split_names_at_blanks` in `tests/login.rs`; `variables_that_clients_do_not_influence` in
`tests/modules.rs`; `a_proxy_on_this_machine_lets_others_in` in `tests/daemon.rs`; more cases in the tests of hosts, text, places, reader and digests.
Changed expected value: `hosts allow = 127.0.0.1` with a tunnel gives `RSY-OPEN-READ` Medium.

Documents: README, design, validation, changelog; in the specification "limited", login, hosts and seven rows of the findings.

## Checked, no error

| Subject | Result |
|---|---|
| Compiling under Rust 1.81, all of `src`, `tests`, `examples`, `fuzz` | no error found |
| Order of `hosts allow` and `hosts deny`, hosts in neither list | as in the manual |
| First fitting rule, `:deny`, `:ro`, `:rw`, `@group`, empty `auth users` | right |
| Names of settings and their first versions | agree with the manual pages read |
| 3.5.2 and 3.2.8 as versions with all fixes, 3.5.0 and 3.5.1 lack one | agrees with release notes and security page, see "Open" for 2024 |
| `a_simple_backup_box`, `the_example_of_the_readme`, `settings_of_newer_versions`, `a_missing_path_was_dangerous_once`, `every_kind_can_be_found` | expected values right |
| Property `an_unknown_version_is_never_better` | holds; it compares only the highest severity |
| Panics and endless loops | none found |
| Text of the input or policy in an output | none found |

## Open

| Subject | Why |
|---|---|
| Six fixes of 3.4.0 (CVE-2024-12084 to -12088, -12747) in 3.2.8 | the notes do not name them, only that 3.2.8 replaces the patched snapshots of 3.2.7; taken as fixed |
| `:deny` or `:ro` behind the same name or a pattern such as `a*` | not noticed; named in the README |
| Worst case of a few billion steps | an estimate, not lowered; a smaller limit for secrets texts would help |
| `RSY-SECRET-UNUSED`, `RSY-USER-WITHOUT-SECRET` | read user rules only as fixed versions do |
| A loopback address and others in one list with a tunnel | counts as limited; named in the README |
| Many small ranges, patterns such as `*.com` | not recognised as wide; named in the README |
| What the manual does not say (unknown names, wrong values, `;`, repeated settings and modules) | reported as Medium; steps in `docs/validation.md` |
| `port` and `address` need a restart | not in the manual, which only says that the file is read again for each connection; a conclusion |

## Not checked

The crates.io searches of the specification, manual pages of versions not named above, the CVE records at cve.org, sizes and stack use on a
device, and any behaviour of a running daemon.
