# reviewer-76: programs that start others, in init-service-audit and systemd-unit-audit

Independent static review, 2026-12-23. Reading only: nothing was compiled, no test was run, and none of the programs was run.
Scope: the change in commit `49b1278572ca` (author's report `reports/agent-76.md`) in both crates and their specifications. The
rest of the crates was reviewed before (`reviewer-61.md`, `reviewer-70.md`) and was read only where the change touches it.

## Sources

Documentation only, fetched with a generic client name:

- util-linux manual pages (`.adoc`, master): unshare, nsenter, setpriv, flock, prlimit, choom, setarch, setsid, switch_root,
  ionice, chrt, taskset, uclampset, su, runuser.
- BusyBox command help (busybox.net, an older version) and busybox(1) of Debian unstable; toybox command help (landley.net).
- Manuals of sudo, doas (OpenBSD, OpenDoas), capsh, ip, ip-netns, ip-vrf, openvt, time, env, timeout, nice, stdbuf, chroot,
  chpst, softlimit, three s6 programs; README of su-exec and gosu.

Not reached: the coreutils manual on gnu.org (the pages on man7.org were used) and login's su(1) of Debian buster.
**No source code of these projects was opened.** Points marked GK are general knowledge and not confirmed by a source.

## Errors found and corrected

Both copies of `src/wrapper.rs` got the same text. Line numbers are init-service-audit / systemd-unit-audit, after the change.

1. `src/wrapper.rs:925` / `:940`, `switch_user`: toybox starts the words behind the user directly ("bypassing shell").
   `su 0 /bin/sh` and `su 0 telnetd` were read as a script and gave only Info. Now a shell or listed service directly behind
   the user is followed as the program. If one is named further behind (`su 0 nohup sh`), the command is unclear. For the
   other versions of `su`, `su USER sh` is a script named `sh`, so the finding is then too strong.
2. `:877` / `:892`, `switch_user`: in `su -- - app` the `-` was the user and `app` a script (Info). `su` skips it there too (GK).
   Now a login shell.
3. `:285` / `:288`, `SWITCH_ROOT`: `-h` was "starts nothing". That is right for util-linux, but toybox starts the program, so
   `switch_root -h /mnt /bin/sh` gave no finding. Now it is followed. With util-linux the finding is then too strong.
4. `:1131` / `:1146`, `next_of_ip`: a variable that can be `exec` was "starts nothing". `ip $X` and `ip netns $X a sh` gave no
   finding in init-service-audit, `ip netns %i a sh` none in systemd-unit-audit. Now unclear.
5. `:489` / `:492`, `SUDO`: `-a`, `-c`, `-r` and `-t` with their long names were missing. The result was unclear, not quiet.
6. systemd-unit-audit only, `src/exec.rs:398`: a program that starts a shell by default did not look at variables.
   `ExecStart=su $X` gave only `SUA-NO-INPUT` (Info), although `$X` can be `app -c telnetd`. Now `SUA-UNCLEAR` too. In
   init-service-audit the shell is High already.

Tests: cases for 1 to 5 in the unit tests of `src/wrapper.rs` and in `tests/wrappers.rs` of both crates, for 6 in
`tests/wrappers.rs` of systemd-unit-audit. One new test function per crate (`a_program_behind_the_user`), and the list
`WRAPPERS` has 35 entries, before 33. The specifications, both changelogs, both `docs/validation.md` and the README of
systemd-unit-audit were adjusted.

## Checked, no error found

- All other rows of the option tables against the documents above: flag, value, optional value, "starts nothing".
- The option reader: groups of letters, shortened long names, values in the same or next word, `--`, end of the words.
- Use of the result in `audit.rs` and `exec.rs`, and the nesting limit.
- Compile errors by reading: `wrapper.rs`, `audit.rs`, `exec.rs`, new tests, and the corrections above.
- Expected results of the new tests, traced by hand.
- The two copies of `wrapper.rs`: `diff` shows only the header, the mark for a terminal and the call of `split_words`.
- Provenance: no sign of copied code or of the table order of a source. This is an impression from reading, not a comparison.

## Differences between versions

- BusyBox knows fewer options. Where it would stop with an error, the crates still follow the program.
- `timeout -t` (old BusyBox), `flock FILE -c`, `switch_root -c` and `nsenter -m[FILE]` agree with the tables.
- `env -e FILE` of toybox is not in the table and is unclear.

## Open issues, both crates

- toybox: with `su -g GID PROGRAM` the first word is the program, not the user. The crates take it for the user and report a
  shell: High at the console, but only `SUA-NO-INPUT` (Info) in a unit without input. `su -u` is unclear.
- Other names of `setarch` (`i386`, `x86_64`, `uname26`) are not in the table: `ISA-PROGRAM` or `SUA-PROGRAM` (Info), also
  where they start a shell by default. With a shell named behind them the command is unclear.
- `setlock`, `pgrphack`, `run-init`, `xargs` and `watch` are not followed.
- `openvt` may read options behind the program (GK); its manual recommends `--`.
- Harmless forms that are unclear: `sudo -k` alone, `prlimit --nofile`, `setsid -d` of toybox, and `runuser -u USER` without a
  program in newer versions.
- Nothing compares the two copies automatically.

## Tests by text search

| Crate | Unit | Integration | of them property | Doc | Fuzz targets |
|---|---|---|---|---|---|
| init-service-audit | 34 | 45 | 3 | 1 | 1 |
| systemd-unit-audit | 54 | 79 | 3 | 1 | 1 |

## Compile confidence

Estimate, not a compilation result: about 90 % for each crate.

## Method

The task asked for the edit tools. The source and test files were changed with them. Most text for the specifications,
changelogs, README and `docs/validation.md` was put in with a small script of the reviewer outside the repository, and the
result was read as a diff.
