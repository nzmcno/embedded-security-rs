# Report agent-76 — programs that start others, in init-service-audit and systemd-unit-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only
owned paths were written; downloaded pages went to the session scratchpad.

## Task

`reports/reviewer-70.md`, "Open", point 2: `runuser`, `setpriv`, `unshare`, `nsenter`, `sudo`, `capsh` and similar were not
followed. A shell behind them gave `PROGRAM` (Info) or `UNCLEAR`, and `runuser` alone, which starts a shell, only `PROGRAM`.

## Changes in both crates

- New `src/wrapper.rs`: one table of options for each program, and the rules for which word is the program. The old table in
  `src/program.rs` is gone. The two files differ only in the mark for programs that open a terminal.
- 44 programs are in the table. New: `runuser`, `sudo`, `doas`, `su-exec`, `gosu`, `s6-setuidgid`, `s6-envuidgid`,
  `s6-applyuidgid`, `setpriv`, `capsh`, `unshare`, `nsenter`, `switch_root`, `flock`, `prlimit`, `choom`, `uclampset`. `su` was
  moved there. `ip netns exec` and `ip vrf exec` are followed too.
- Options: letters in a group, values in the same or the next word, optional values only in the same word, shortened long
  names, `--`. An unknown option, a missing value or a missing program is `UNCLEAR`.
- Commands as text (`runuser -c`, `su --session-command`, `flock FILE -c`, `capsh -- -c`) use the existing limit of 4 levels.
- Default shells: `su`, `runuser`, `sudo -s` and `-i`, `doas -s`, `unshare`, `nsenter`, `capsh --`, `setarch`, `linux32` and others.
- Other files than those of the image: `switch_root`, `chpst -/`, `nsenter -a/-m/-r`, `sudo -R`, `unshare -R`, `capsh --chroot`,
  `ip netns exec`, besides `chroot`. `unshare --mount` alone does not count: the new namespace starts with the same mounts.
- Another user or other rights change no severity. `ROOT` now says "is started as root". In the systemd crate the state of
  `User` is that of the unit, whatever the command does; the README says so.

## Left out

| Programs | Now | Why |
|---|---|---|
| `firejail` | always `UNCLEAR` | about 150 options and own profiles |
| `systemd-run`, `run0` | always `UNCLEAR` | work through the service manager |
| `newgrp`, `sg` | always `UNCLEAR` | rules of their own, rare in start-up files |
| `env -S`, `sudo -e`, `openvt -u` | `UNCLEAR` | divide a text, start an editor, or a login for another user |
| `xargs`, `watch`, `strace`, `systemd-cat`, `systemd-inhibit`, `tini` | as before: `PROGRAM`, or `UNCLEAR` if a shell is named | not evaluated |

## Changed results

- Existing test changed on purpose: init `tests/commands.rs`, `unclear_commands`: `ip netns exec x /opt/x` and
  `ip net e x /opt/x` are now `PROGRAM` (moved to `scripts_and_unknown_programs_are_named`). In the systemd crate no
  existing expectation changed.
- Without an existing test, now covered: `su USER FILE` is `SCRIPT` instead of `CONSOLE-SHELL`; `ionice -p` is quiet instead of
  `UNCLEAR`; `timeout --signal KILL 5 sh` is followed. **An unknown option in front of a shell is now `UNCLEAR` (Medium), also
  for the programs that were followed before with such an option.**

## Tests

Counted by text search. New: `tests/wrappers.rs` in both crates, 11 unit tests in each `src/wrapper.rs`. Extended:
`tests/agreement.rs` and the property test `wrapped_shell_is_found`.

| Crate | Before | Now |
|---|---|---|
| init-service-audit | 23 unit, 31 integration | 34 unit, 44 integration (3 property), 1 doc test, 1 fuzz target |
| systemd-unit-audit | 43 unit, 64 integration | 54 unit, 78 integration (3 property), 1 doc test, 1 fuzz target |

Every new program is tested with an unknown program, a shell, a telnet server and a program in `/tmp` behind it, and with an
unknown option or a missing program. `capsh` only starts a shell, so it has cases of its own. Expected results were traced by hand.

## Sources and licences

Manual pages, command help and README files only; the list is in `THIRD_PARTY_NOTICES.md` of both crates. No source file of
util-linux, sudo, BusyBox, libcap, systemd or the others was opened. Requests used the client name `crate-research/1.0`.

## Not checked

- Behaviour of the real programs. The pages describe current versions; older ones and those of BusyBox and toybox can have fewer
  or other options. Their command help was read, but it does not describe every case.
- The configuration of `sudo` and `doas`, the shell of the user in `/etc/passwd`, and the environment (`SHELL`).
- Compilation, clippy and rustfmt. Some test lists may be broken into lines differently by rustfmt.
- No independent review yet.

Compile confidence, an estimate: about 90 % for each crate without a change.

## For the coordinator

- The specifications and the `docs/validation.md` files are updated; registry and task files are not.
- Both crates now hold three nearly equal modules. A shared package would remove the copies.
