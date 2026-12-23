# Report agent-98 — crontab-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No repository scripts and no
state-changing git commands. Only owned paths were written, with the write and edit tools. Used in the shell besides
reading: requests to public web sites with a generic client name, unpacking of downloaded archives in the scratch
folder, `mkdir` and `cp` for folders and licence files, `cmp`, `grep`, `sed -n`, `awk` and `wc` for reading and text
checks, and short inline Python that only read files, to turn HTML into text and to count the entries of tables.

## Decision

| Capability | Decision | Output |
|---|---|---|
| crontab-audit (P2) | CREATE `embedded-sec-crontab-audit` | crate, `specifications/crontab-audit.md`, `tasks/crontab-audit.md` |

Closest: `chkcrontab` checks the form of crontabs, `sootmark-persistence` marks some commands of a running host. Both need
`std` and show the text. A negative search is no proof of absence.

## Sources and licences

The cron of Debian and cronie were read in the parts under permissive licences. The source of BusyBox, dcron, fcron and
anacron was not opened. A short start script of Buildroot (GPL) was opened; nothing was taken from it. The OpenWrt wiki
asks for a check against automatic access and the wiki of Alpine refused the request. Neither was gone around.

## Facts that surprised

- The cron of Debian ignores the whole file after one wrong line, cronie only the line.
- `crontab -n` is a dry run in Debian. In cronie it changes the host of a cluster; there the check is `-T`.
- A backwards range such as `22-6` is accepted by Debian and never fits. cronie refuses it.
- The manual of dcron describes no column for the account in `cron.d`.

## Choices

- The caller names the cron program. `Unknown` is judged like the worst one.
- Unknown programs are Info, once per file, since every usual crontab has some. What cannot be followed is Medium for root.
- `perl -e` and similar are Low, since usual packages have such lines.
- Writable places are those of `embedded-sec-sudoers-audit`, plus sticks and cards below `/mnt`.

## Static self-review

The source was read again as a compiler would, and expected results were traced by hand. Fixed on the way:

1. **No finding:** a command in `$(( … $( ) … ))`, and `$((a); (b))`, which is no calculation.
2. **No finding:** backquotes with a backslash inside, and a program written as `{a,b}`.
3. **No finding:** the last command of a group behind a `case` was taken for a pattern.
4. **No finding:** `~root/../tmp/x`, and `http://localhost:x@host/`, which counted as the device itself.
5. Too mild: text that goes from a writable file into a shell was Medium, now High for root.
6. Exact names of settings counted as misspelled, a table was not in order, and a few types and imports were wrong.
7. The helper of the file tests judged user crontabs as another account than root, so expected severities were wrong.

Text checks: 53 different codes, each in the README and in a test; the licence files are identical to those of the root.

## Not checked

- Compilation, borrow checks, lints, formatting, sizes and stack use. Numbers in the README are estimates by hand.
- Nothing was compared with a running cron program or shell, or with real files of a distribution. The texts in
  `tests/typical.rs` are synthetic.
- BusyBox crond: joined lines, settings without blanks and the ordinary `%` come from comments in `unbidden` 0.3.4.
- dcron: what a wrong line or a missing line feed does is assumed.

## Unresolved issues

- A variable with a writable place as target of an output gives no finding.
- `cd` behind `&&` or in an `if` counts as done.
- An archive that is fetched, unpacked and then run is not recognised.
- On OpenWrt `/var` usually leads to `/tmp`. This is only in the README.
- Text that is run from an input is High if any command of the line touched a writable place. This can be too severe.

Compile confidence: about 70 % that the library compiles without a change, about 55 % for library and tests together.
Both are estimates, not measurements.

## Registry record

```json
{"id":"crontab-audit","priority":"P2","decision":"CREATE","evidence":["https://crates.io/crates/chkcrontab","https://crates.io/crates/sootmark-persistence","https://crates.io/crates/unbidden","https://crates.io/crates/cron-ledger","https://crates.io/crates/cronp"],"gap":"No crate found that judges the text of crontabs for a named cron program in no_std without returning the text; parsers for times and std programs exist","target":"PORTABLE_NO_STD","license_review":"DONE","owner":"agent-98","repo":"https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-crontab-audit","dependencies":[],"status":"STATIC_REVIEWED","validation":"NOT_RUN","files":35,"tests":"42 unit, 36 integration (4 property), 1 doc test, 1 fuzz target; authored, not run"}
```
