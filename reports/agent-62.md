# Report agent-62 — init-service-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only
owned paths were written; downloads went to the session scratchpad.

## Decision

| Capability | Decision | Output |
|---|---|---|
| init-service-audit (P2) | CREATE `embedded-sec-init-service-audit` | crate, `specifications/init-service-audit.md`, `tasks/init-service-audit.md` |

`unbidden` 0.3.4 (MIT) comes closest: it reads both files, also in the BusyBox form. It needs `std`, a directory tree
and many dependencies, and it is an inventory that returns the command text. `sootmark-persistence` 0.4.1 covers
neither file, `yinetd` 0.0.0 is an empty program.

## Sources

- Read as documentation: comments of the BusyBox example `inittab`, BusyBox command help, Buildroot manual, manual pages
  of sysvinit, util-linux, mingetty, inetutils, netkit, NetBSD, OpenBSD and FreeBSD, ETSI EN 303 645 V3.1.3.
- Read as source code: inetd of NetBSD, OpenBSD and FreeBSD (BSD style), two files of `unbidden` (MIT).
- **Not opened:** source code of BusyBox, procd, sysvinit and GNU inetutils.
- **Not readable:** the OpenWrt documentation (bot check, not bypassed) and the text of the EU Cyber Resilience Act
  (empty answer). The procd actions come from the summary of a web search. The regulation is not cited.

## Decisions the task left open

- The caller states `ImagePurpose`. It changes only findings about the console.
- Findings do not name the program, because a damaged line can put a password there.
- Unknown programs and all scripts are Info findings, so a clean report cannot hide them.
- The SysV form is reported and not judged; its commands are checked all the same.
- A console shell, a missing `inittab` and `sulogin --force` are High in a release image.
- Listen addresses do not lower a severity.

## Static self-review

The author wrote and reviewed the code, so an independent review is still needed. The source modules were re-read, and
the expected results in `tests/` were traced by hand. Text searches (no project code was run) showed that all 38 finding
codes are in the README and in the tests, that the list lengths in `src/program.rs` fit, and that both licence files
equal the root copies.

Changed on the way:

1. Programs of the quiet list gave no finding behind a network port, as in `tcpsvd 0 99 cat file`. They give
   `ISA-PROGRAM` now.
2. `start-stop-daemon -x /bin/busybox sh` without `--` gave no finding, because the arguments were lost.
3. `start-stop-daemon --pidfile X --exec Y`: `X` was read as the first argument of the program.
4. `/bin/busybox -sh` in `inetd.conf` was only an unknown program. The `-` is removed now.
5. In the SysV form, unknown actions were reported although the specification says that actions are not judged.
6. An entry `service off` in the NetBSD form was reported as an active clear text service.

## Unresolved issues and assumptions

- Undocumented behaviour of BusyBox init: `#` inside a line, a backslash at the end, letter case, blanks, three fields,
  an empty file. What `unbidden` says about it was not verified. How BusyBox inetd reads its file is not documented.
- Only options from the documentation are in the tables. Option meanings differ between implementations, for example
  `-l` of telnetd; the reading that finds more was chosen.
- That `cttyhack` and `openvt` start a shell without arguments is an assumption. BusyBox's help page does not list
  `cttyhack`.
- A SysV file without an action that only SysV has is judged as BusyBox.
- Severities, program lists and writable places are the author's judgement.
- Stack use (about 4 KiB) and report size are calculated, not measured. rustfmt was not run.
