# reviewer-89 — sudoers-audit, package of agent-87

Date: 2026-12-23. First independent review of `crates/embedded-sec-sudoers-audit`. Method: reading and tracing by hand.
**Nothing was compiled or run**: no cargo, rustc, rustfmt, tests, examples or scripts of the repository, no state-changing git.

| Compile errors | Wrong tests | Compiles (estimate, not a compilation result) |
|---|---|---|
| 0 found | 0 found; doas texts in the tests had no last line feed, which hid an error of the crate | about 85 %, after many changes in `programs.rs`, `rules.rs` and `doas.rs` |

| Tests (counted by text search) | Unit | Integration | of these property | Doc | Fuzz targets |
|---|---|---|---|---|---|
| before | 40 | 46 | 4 | 1 | 1 |
| now | 42 | 48 | 4 | 1 | 1 |

Sources: sudo 1.9.17p2, `NEWS` and `def_data.in` of `main`, the advisories on sudo.ws, OpenDoas 6.8.2. No copyleft source and no
collection of misuse techniques was opened. No code, comment or table was copied.

## Fixed

Line numbers are those after the change, in `crates/embedded-sec-sudoers-audit`.

| Place | Error | Fix |
|---|---|---|
| `src/programs.rs:715`, `:732` | **too mild (Low):** fixed arguments that open an editor or a pager (`systemctl status`, `crontab -e`, `git log`), `tee` to a file that decides about rights, a package or service from `/tmp` | full rights; `--no-pager` makes it one to review |
| `src/programs.rs:464` | **no finding:** `systemctl ""`, `crontab ""`, `unshare ""` and a few others | full rights |
| `src/programs.rs:753`, `:798` | **too mild:** `sh -c vi`, `sudo vi`, `chroot /srv` without a program. Too severe: `find /tmp …` | the program behind an option is looked at; `find` only behind `-exec` and similar. `find` is a program that starts others, as the README said |
| `src/programs.rs:59` | **too mild:** many usual programs were unknown (Low) | 400 instead of 206 entries |
| `src/programs.rs:587`, `:624` | **too mild:** `vim.tiny`, `nc.openbsd`, `mkfs.ext4`, `/usr/bin/python3*` were unknown | variants, and the text in front of a wildcard; endings of scripts are left out |
| `src/programs.rs:471` | **no finding:** `/opt/own/sync`, `/usr/bin/sync2`, `/opt/own/cat /x` counted as harmless | harmless only in the usual directories |
| `src/rules.rs:532`, `:629` | **too mild:** `SETENV: a, NOPASSWD: b` was only Medium; the same for `CHROOT` and `(ALL, !root)` | reported again if a later command is more serious |
| `src/rules.rs:456` | **too mild:** `(%root)`, `(%#0)`, `(#00)` were another user | root |
| `src/rules.rs:81` | **too mild:** a broken `Defaults` line, which sudo drops, took back an earlier `!authenticate` | its settings do not count for the rules |
| `src/rules.rs:548` | **too mild:** CVE-2023-27320 was missing | any `CHROOT` is full for sudo 1.9.8 to 1.9.13p1 |
| `src/rules.rs:610` | too severe: a later rule for root, or with `()`, took a refusal back | such rules are not compared |
| `src/doas.rs:443` | **no finding:** a last rule without a line feed; doas refuses everything then | `SDO-SYNTAX` |
| `src/doas.rs:40`, `:47` | `no\pass` was a name, but is a keyword; user ID `00` was not root | read as `parse.y` does |
| `src/include.rs:50` | `%h` in an include: Info or nothing with `with_all_files` | High |
| `src/path.rs:67` | `/var/run/media` and `/var/run/shm` were promised in the README, but missing | added |
| `src/path.rs:87`, `:116` | secrets such as `/etc/shadow-` and `/etc/config`, and files such as `/etc/cron.weekly` and `/etc/environment` were missing | 23 instead of 9, 67 instead of 33 |
| `src/variables.rs:9` | variables such as `PERLLIB`, `GIT_EXEC_PATH`, `SYSTEMD_PAGER` were only Info | 25 more, and 3 weak ones |

New tests: `names` and `fixed_arguments` in `programs`, `a_later_command_can_be_worse`, `the_last_line_feed`; more cases in the other
tests of rules, defaults, files, doas, paths, variables and judge. No expected value was changed. `check_doas_with` now adds a missing last line feed.

Documents: README, design, validation, changelog, notices; in the specification CVE-2023-27320, `%h`, the last line feed and the keywords of doas.

## Checked, no error

| Subject | Result |
|---|---|
| Compiling under Rust 1.81, all of `src`, `tests`, `examples`, `fuzz` | no error found |
| Words, escapes, joined lines, comments, NUL, `#1000`, digests, IPv6, tags, options before tags, arguments with `=` | as in `toke.l` and `gram.y` |
| Includes: order, names that are left out, relative paths, loops; a second definition of an alias | right |
| `(ALL, !root)`, `(:group)`, `()`, `!!`, `!` in aliases, `Defaults:user !authenticate` | right |
| 163 options and their forms | the same names as in `def_data.in` of `main`; forms agree |
| Ranges of CVE-2019-14287, CVE-2019-18634, CVE-2021-3156, CVE-2023-22809, CVE-2025-32462, CVE-2025-32463 | as in the advisories; `NEWS` of `main` names no later CVE |
| Panics and endless loops | none found; every loop takes input or has a limit |
| Text of the input in an output | none found; the new names come from tables |
| Expected results | well over 25 traced, with all of `typical.rs`, the lists with several findings, and all new ones; property tests are sound |

## Open

| Subject | Why |
|---|---|
| `cp`, `sed`, `tar`, `rsync`, `docker` and others with fixed arguments are Low, also without a password | needs a judgement for each program; the README says so |
| A regular expression that fits every program is one step below full rights | not evaluated |
| A checksum makes a program in a writable place Low | the manual warns if the user can write the program itself, but uses such a rule as an example |
| An alias in a broken line is used, although sudo drops the line | the line has a High finding |
| `(#-1)` as a run-as user before 1.8.28 | written like this it is very unlikely |
| Variants of names are guessed: every `vim.x` is `vim` | can be too severe |
| CVE-2021-23240, CVE-2022-43995 and other weaknesses that depend on how sudo was built are not known to the crate | the text of the rules does not show it |
| `registry/` and `tasks/` may still name 206 programs or the old test counts | not my assignment |

## Not checked

The source of sudo-rs and what it supports, the crates.io searches of the specification, sizes and stack use on a device, and any behaviour of
the running programs. The steps are in `docs/validation.md`.
