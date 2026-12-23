# Report agent-73 — fstab-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only
owned paths were written; downloads went to the session scratchpad.

## Decision

| Capability | Decision | Output |
|---|---|---|
| fstab-audit (P2) | CREATE `embedded-sec-fstab-audit` | crate, `specifications/fstab-audit.md`, `tasks/fstab-audit.md` |

The crates found read or edit the file and need `std` or `alloc`. `mount-fstab` checks a few rules. The closest tool is
`mountmap`, a Python program on GitHub, judged by its README.

## Licence review: PENDING

While candidates were compared, about 110 lines of `reforge-systemd-fstab` and `reforge-mount-options` were displayed.
Both are LGPL-2.1-or-later and adapted from systemd and util-linux. Nothing was copied, and the rules rest on manual
pages, but the author has seen the code. Somebody else should compare `src/text.rs` and `src/entry.rs` with them. Source
of util-linux, BusyBox, systemd and Linux was not opened.

## Facts that differ from what one may expect

- `x-systemd.verity`, named in the task, is not in `systemd.mount(5)` of version 263. mount has `verity.*` options.
- `user=NAME` does not permit users to mount.
- A bind remount clears the protections that it does not repeat.
- systemd orders mounts by path, so a later parent does not hide a child there.
- `fstab(5)` and `mount(8)` describe `defaults` differently.

## Decisions the task left open

- The caller names the reader. Without a name, protections that depend on it do not count.
- `Place` in the findings about `nosuid`, `nodev` and `noexec` says whether path, type or caller led to the judgement.
- `noexec` is at most Low, `hidepid` Info, a password in the options High.
- One walk per entry over the text, with a common budget of 8,000,000 bytes and a High finding if it is used up.

## Static self-review

The author wrote and reviewed the code, so an independent review is still needed. The modules were checked again for
compile errors, and the expected results in `tests/` were traced by hand. Text searches showed that all 86 finding codes
are in the README and in the tests (the work limit by its kind), that the lengths of all arrays match, and that both
licence files equal the root copies.

Changed on the way:

1. The first check for passwords in a source took `HOST:/a:b@c` for one.
2. `unbindable` and `runbindable` were unknown options.
3. `user,suid` on FAT was High, although FAT cannot hold setuid programs.
4. A method was `const fn` with `&self` on a type that holds a mutable reference. It is a normal method now, because this
   was not certain to compile with Rust 1.81.
5. The property test had a slice of a temporary where a static one is needed, and an option that used the placeholder.

## Unresolved issues and assumptions

- General knowledge without an opened source: FAT holds no setuid bits or device nodes, comments after leading blanks,
  fixed line buffers, `findmnt --verify`.
- From search results only: tmpfs starts with mode 1777; build options of BusyBox; `hidepid` and systemd-logind.
- A `remount` line does not correct the judgement of the earlier line, so such tables get findings that no longer hold.
- A bind mount of a removable or network source is judged by its mount point.
- `nosuid` counts for BusyBox even if a small build does not know it.
- Lists of options were compiled from the documents. Newer or older options appear as unknown (Low).
- Resource numbers are estimates. Formatting was not checked with rustfmt.
- Nothing was compared with a real reader. `docs/validation.md` lists the steps.
