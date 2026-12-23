# reviewer-61 — init-service-audit

Date: 2026-12-23. Method: reading and tracing by hand. No cargo, rustc, rustfmt, tests, examples or repository scripts were
run; no state-changing git commands. Edits were made with inline Python text replacements that ran no repository code. The
compile statement is an **estimate**.

| Package | Compile errors | Logic errors fixed | Compiles (estimate) |
|---|---|---|---|
| embedded-sec-init-service-audit | 0 found | 17 | high |

## Sources

Read: `getconfigent`, `skip` and `nextline` of inetd in FreeBSD (`main`), OpenBSD (`master`) and NetBSD (`trunk`,
`parse.c`), BSD licences, from the GitHub mirrors, printed to the terminal and not stored. Their manual pages were not read
again. Source of BusyBox, procd, sysvinit and GNU inetutils was **not** opened. Statements below about shells, util-linux
and iproute2 come from general knowledge, not from a source read in this review.

## Fixed: no finding at all

1. `src/program.rs`, quiet list: `ip netns exec x telnetd` and `ip -batch file` were silent. Now `ISA-UNCLEAR`, also for
   shortened words.
2. Quiet list: `mdev`, `ifup`, `ifdown`, `modprobe` run commands from their own configuration. Now `ISA-PROGRAM`.
3. `src/audit.rs`: `busybox -sh` in inittab was taken for a help option. Now `ISA-UNCLEAR`.
4. `linux32`, `linux64` without a program start a shell. Now `ISA-CONSOLE-SHELL`; `setarch x86_64` was only unclear.
5. `chroot /mnt /sbin/init` and `chroot /mnt inetd` use files that were not supplied. Now `ISA-PROGRAM` and
   `ISA-INETD-CONFIG`; the same for `start-stop-daemon --chroot`.
6. `src/command.rs`, `next_command`: `true &>x sh` is two commands in a POSIX shell. `sh` was read as an argument of `true`.
7. `next_command`: the end of `$'...'` was found wrongly, so `true $'\'' ; sh #'` was one quiet command. Now `ISA-UNCLEAR`.
8. A server behind a port without arguments (`env`, `busybox`) gave nothing. Now `ISA-PROGRAM`.

## Fixed: finding too weak or wrong

9. `next_command`: in `echo $(true)#; sh` the `#` was taken for a comment and hid `sh`. Only `ISA-HASH` remained.
10. `. /dev/ttyS0`, `python3 /dev/ttyS0`, `sh dev/ttyS0` were "a script" (Info). They are console shells.
11. `sh $X`, `. $X` were "a script". The variable can be empty. Now `ISA-UNCLEAR`.
12. `python3 -c '...("/bin/sh")'` and `python3 -i x` were only Info. `ISA-UNCLEAR` is added.
13. `nc ... | sh` and `sh` with `/dev/tcp/` counted as a console shell, so Info for `Development`. Now `ISA-NET-SHELL`, High.
14. `telnetd -E '/bin/login -f root'` and the same for getty were Medium. Now `ISA-NET-SHELL` and `ISA-AUTOLOGIN`, High.
15. `src/inetd.rs`, `check_server`: `/bin/cat sh` starts a shell if `/bin/cat` is a link to BusyBox. The name in `argv[0]` was
    thrown away. Now `ISA-UNCLEAR` as well.
16. `on#x` and `off#x` (NetBSD) were not recognised. `Internal` counted as built in, but the BSD programs compare the case.
17. An indented `address: service ...` line was not evaluated alone. `{sh,-i}` was only Info.

## Fixed: texts

- The crate said that quotes follow all three BSD programs. OpenBSD has no quotes, FreeBSD sees them only at the start of a
  word.
- README advice: a getty locks everybody out if no account can log in at that terminal; move updates or logs that use FTP or
  TFTP before removing it. The order "decide how to get in first" and the warning about deleting `inittab` were right.
- README, specification, design notes and finding descriptions follow the changes.

Tests: cases for each fix except `start-stop-daemon --chroot` in its long form. One expectation changed
(`getty -l '/bin/login -f root'`), one lexer expectation changed (`&>`).

## Checked without a finding

- Borrows of the line buffer in `check_text`, `check_shell`, `check_entry` and `check_server`; closures over `&[&[u8]]`;
  array lengths (26 wrappers, 24 shells, 67 quiet programs after the change); API of Rust 1.81.
- Every loop moves forward; nesting ends at 4 levels with `ISA-UNCLEAR`. 48 and 49 words, 1024 and 1025 bytes, 512 and 513
  lines, 65,536 and 65,537 bytes; each limit gives a finding.
- CR LF, NUL, missing newline at the end, comments, continuation lines, address prefixes, `tcpmux/+`, `wait.max`, user and
  group forms.
- No public type, message or panic holds text of the files. Damaged lines change only kinds and line numbers.
- Scripts and unknown programs always give at least Info. `ImagePurpose` changes severities only.
- License files are identical to those in the root.

## Open

1. BusyBox init: `#` in a line, backslash at the end, letter case, blanks, three fields, an empty file. Known only from
   documentation or from what `unbidden` says; how BusyBox inetd reads its file is not documented. `ISA-*` findings mark these
   places. A test on a running system can answer it.
2. `ISA-NO-ENTRIES` is Medium for both purposes, but a missing `inittab` is High for a release and Info for development.
   If BusyBox uses its defaults for an empty file too, the first should follow the second.
3. Interpreter options with a value (`python3 -W ignore`) look like a script, so a prompt is only Info.
4. `unshare`, `sudo`, `switch_root`, `flock` and similar are not followed. Named shells give `ISA-UNCLEAR`, otherwise
   `ISA-PROGRAM`. In the README.
5. `cd /tmp && ./x` gives no `ISA-WRITABLE`; `dropbear -B` gives only `ISA-PROGRAM`. In the README.
6. The rule for `nc` covers the whole command line, so an unrelated shell there counts as a network shell.
7. The procd actions and the quotations from ETSI EN 303 645 were not checked again.
