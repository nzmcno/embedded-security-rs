# reviewer-68 — snmpd-config-audit

Date: 2026-12-23. Method: reading and tracing by hand. No cargo, rustc, rustfmt, tests, examples or repository scripts were run; no state-changing git commands. The compile statement is an **estimate**.

| Package | Scope | Compile errors | Logic errors fixed | Compiles (estimate) |
|---|---|---|---|---|
| embedded-sec-snmpd-config-audit | all, and `specifications/snmpd-config-audit.md` | 0 found | 16 | medium to high |

**Source compared:** net-snmp 5.9.5.2, commit `319bbd0bb36547992c0e1302fef278c6f49d0c80`, archive downloaded to my own scratch folder. Read for facts, nothing copied.

**Deviation from the brief:** to list the registered keywords, I ran one read-only `perl -ne` line, besides `grep`, `sed` and `awk`, over the downloaded net-snmp source. It ran no project code and changed no file. All edits were made with the edit and write tools.

## Fixed

Line numbers are those after the review.

1. `src/report.rs:554` `member` (gap A): `group NAME any SECNAME` with a `com2sec` line of that name was judged for the community only. Users are now judged too.
2. `src/report.rs:364` `widened`, `src/vacm.rs`: `setaccess`, `authaccess`, and `authuser` or `authgroup` with other types than `read` or `read,write` can write into an earlier entry with a lower level or the model `any`. Example: `access g "" any noauth exact v none none`, then `setaccess g "" usm priv exact write v` opens writing for everybody in the group. That was missed.
3. `src/vacm.rs:370`, `src/report.rs:410`: short lines for reading only name the view `none` for writing. `view none included .1` lets all of them write. That was silent.
4. `src/vacm.rs:241`, `src/report.rs:156`: names that snmpd makes (`comm1`, `grpcomm1`, `viewComm1`, `viewUSM1`) in lines of the owner. `com2sec comm1 default x` can open the access of an `rwcommunity` line. The crate said "nothing completes this line", also `SNMPD-NO-ACCESS`. Now `SNMPD-NOT-JUDGED`. The README named `anonymousSecName001`, which occurs only in comments of the source.
5. `src/vacm.rs:481`, `:501`: names in groups are cut to 32 characters by snmpd. They were compared in full.
6. `src/vacm.rs:743`, `:786`: `0/0` as a source was a host name. It is everybody.
7. `src/vacm.rs:382`: quoted words with blanks fall apart when snmpd reads them again. `rouser alice "noauth prefix _all_ _all_ _all_"` was called refused, but opens access. Now marked and judged as the worst case.
8. `src/users.rs:253`: `-Y` and long options in `trapsess` and `proxy` hold a configuration line. Now `SNMPD-NOT-JUDGED`.
9. `src/keyword.rs` (gap B): see the table below. Three new codes.
10. `src/report.rs` `not_judged`: `SNMPD-NO-ACCESS` could stand next to `SNMPD-NOT-JUDGED`. Not any more.
11. `src/vacm.rs:662`: masks with a sign (`+80`, `-1`) are accepted by snmpd, the crate said refused.
12. `src/vacm.rs:389`: `-V ""` is refused by snmpd, the crate was silent.
13. `src/users.rs:28`: `createUser` with `NOAUTH` or a key that is not hexadecimal is refused by snmpd; the crate accepted it. An empty or missing name after `-M` or `-e HEX` is accepted by snmpd; the crate said refused.
14. `src/keyword.rs`: `dontRetainLogs` was unknown to the crate. `notificationLogMax` is only in a part of the source that is never compiled, and was treated as known.
15. `src/server.rs:158`: `master +1` is on.
16. `src/server.rs:185`: `agentXPerms -1` opens the socket for everybody.

Tests: new cases for each of these in the unit tests or in `tests/`, and new lines in the redaction and property tests. Two expectations were wrong or changed: `createUser -M`, `-e 0x01` and `""` (now accepted), and the work limit test (one more walk for the view `none`). README, design, validation, changelog and specification follow.

## Keywords of gap B

| Keyword | What 5.9.5.2 does | Decision |
|---|---|---|
| `setEvent`, `cron`, `at`, `repeat`, `_schedTable`, `_mteESetTable` | the agent writes a value itself, with the rights of its internal user | `SNMPD-INTERNAL-WRITE`, Medium |
| `override` | a fixed value replaces the answer; with `-rw` it can be changed in memory | `SNMPD-OVERRIDE`, Low |
| `quit` | does not stop the reading; the agent ends right after its start | `SNMPD-QUIT`, Medium, if on |
| `sourceFilterType`, `sourceFilterAddress` | list of accepted or refused addresses, can only close | `SNMPD-NOT-JUDGED` |
| `deliverByNotify` | sends parts of the tree in notifications | `SNMPD-NOT-JUDGED` |
| `targetAddr`, `targetParams` | targets of notifications, the second with a community or user name | `SNMPD-NOT-JUDGED` |
| `monitor`, `notificationEvent`, `defaultMonitors`, `linkUpDownNotifications` | send notifications only; a write needs `setEvent` | ignored, reason in the source |
| `agentSecName`, `iquerySecName`, `iqueryVersion`, `iquerySecLevel` | who asks internally; the access lines still decide | ignored, reason in the source |
| `logmatch`, `file` | read a file that the owner names; no write to the tree, no program | ignored, reason in the source |

For the other entries of `IGNORED` I looked up where they are registered, and searched the main modules (ping, traceroute, lookup, sendmail, disk, processes, notifications, expressions, tables) for calls that start programs. None was found. I did not read every one of these handlers completely.

## Checked without a finding

- Lines, sections, includes, NUL, quotation marks and escapes against `read_config.c`. A last line without a line feed, and more than `u32::MAX` lines (the number stays at the maximum).
- Sources: `!`, first match, `NETWORK`, `COMMUNITY`, `default`, IPv4 address in lines for IPv6, mapped addresses. `0.0.0.0` and `::` without a mask match nobody.
- The early returns for denied sources, for nobody and for the other family hide no access.
- `rouser` without a level is `auth`; the position of `-s` in `authaccess`; the group `grp` and 28 characters.
- `disableSNMPv1`, `disableSNMPv2c`, `disableSNMPv3` work for received messages.
- `createUser`: short forms, default protocols, an empty protocol, one passphrase for both.
- Joining of `agentaddress`, order of `trapcommunity`, letters without a value in sessions.
- Budget: each walk is paid first, also the new ones. `Findings<0>` counts.
- Output: kinds, numbers and counts only. All 60 codes are in the README and in the expected results; `SNMPD-WORK-LIMIT` is tested through `contains`.
- "Ten findings" of the README example, and the three typical configurations.

## Open

1. The access behind the made names is marked, not followed. The number counts the lines of all files.
2. `rouser alice badlevel` is refused, but its `group` entry stays. A line `access grpalice ...` could use it. The crate does not see that member.
3. `group ... any` now gives High findings also if no SNMPv3 user of that name exists. The crate does not compare with `createUser`, which is often in the other file. Stated in the README.
4. `widened` takes the lowest level of all earlier entries that fit, snmpd takes one of them. It can report too much.
5. The length of a key after `-l` and the types in `override` are not checked.
6. `[snmp]` settings about certificates and `sshtosnmpsocketperms` are not judged.
7. A line with a quoted word that has a blank is judged as the worst case, also if snmpd refuses it.
8. Not checked: build options of distributions, versions other than 5.9.5.2, size and time estimates in the README.

## Compile confidence

**Medium to high, an estimate and not a compilation result.** No error was found by reading. The places I would look at first: the returned iterators in `src/vacm.rs` and `src/report.rs`, and the borrow of `self` in `follow` and `member`.
