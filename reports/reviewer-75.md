# Report reviewer-75: fstab-audit

Date: 2026-12-23. Independent static review of `crates/embedded-sec-fstab-audit` and `specifications/fstab-audit.md`. Nothing was compiled, run or tested. No state-changing git commands.

**Method.** Manual pages (man7.org, manpages.debian.org), kernel documentation and the BusyBox help text were downloaded to the scratchpad with the client name `crate-research/1.0`. Inline Python only replaced text in the owned files and stripped HTML; `awk`, `sort` and `comm` counted array entries and compared wording. No source of util-linux, BusyBox, systemd or Linux was opened.

## Compile errors

None found. Checked on purpose: `Emit<'e>` and its reborrows, the closure over `self.sink`, the guard in `finish`, `impl Iterator<Item = Self>` (allowed since Rust 1.74), slice patterns, closures with coercions, private items in `tests/`. The lengths of all static arrays were counted and match.

## Fixed

| Place | Error | Fix |
|---|---|---|
| `src/report.rs`, `check_bind` | silent: `/data /data none remount,bind,rw` took over the `nosuid,nodev,noexec` that it clears | a remount takes over nothing |
| `src/report.rs`, `Cover` | silent: a bind mount took protections from a later line, from a line with `noauto`, or from a mount hidden below a later one; the upper layer of an overlay counted as in memory for the same reason | only what is mounted by then; an earlier `remount` can weaken it |
| `src/report.rs`, `place` | a bind mount of removable or remote content was judged by its mount point only | the place of the original counts if it is from outside |
| `src/entry.rs`, `Flags::apply` | `nosuid=recursive`, `ro=vfs` counted for every reader; `nosuid=vfs` counted, although only `ro` and `rw` have a layer | only for `UtilLinux` and `Systemd`; otherwise `FSTAB-VALUE-UNCLEAR` |
| `src/family.rs`, `Family::of` | silent: `curlftpfs#HOST` with the type `fuse` | read like `fuse.curlftpfs` |
| `src/special.rs` | silent: unknown FUSE program; `mode=777` on devtmpfs | `FSTAB-TYPE-UNKNOWN` (Low); `FSTAB-MODE-OPEN` |
| `src/report.rs`, `check_secrets` | passwords in `user=NAME:PASSWORD` (curlftpfs) and `key=...passwd=` (eCryptfs) were not reported as such | High |
| `src/report.rs`, `walk` | an entry with a path of 1 MB was read again for every line at the price of one walk | the price rises with every 64 bytes |
| `src/special.rs`, `src/network.rs` | ignored corruption (dm-verity) and unprotected NFS were Medium also for system directories; High in `uboot-env-audit` and `kernel-config-audit` | High there, Medium elsewhere |
| `tests/mounts.rs`, `overlays` | the expected result was wrong: the overlay came before the tmpfs of its upper layer | corrected, both orders tested |
| README, specification, `src/lib.rs` | versions of the new values, BusyBox, bind and remount | see the files |

Three more expected results changed on purpose (severity of dm-verity, unknown FUSE program twice). All other expected results in `tests/` were traced and hold.

## Questions of the assignment

- **A later `remount` that corrects:** not changed. Whether a reader applies such a line at start is not documented, so the finding about the first line is cautious, not wrong. The README says so.
- **A later `remount` that weakens:** the line has its own findings. This failed only for `remount,bind` with the mount itself as source.
- **Budget used up:** nothing is silently fine. Options of an original are then unknown and count as missing, hints count as not stated, and there is a High finding.
- **BusyBox and `nosuid`:** the README named it in the wrong place. It is now among the things to know and under "It can miss".
- **Passwords:** High agrees with `account-file-audit`.

## Provenance

`src/text.rs`, `src/entry.rs` and `src/family.rs` as the author left them were compared with `src/lib.rs` of `reforge-systemd-fstab` 0.1.0 and `reforge-mount-options` 0.1.0 (docs.rs). **Nothing copied or closely followed was found.**

- Equal lines longer than 12 characters: five, all common Rust (`derive`, `use super::*;`, `impl` headers, `raw: &'a [u8],`). Equal runs of five words: only the same.
- Names in common: `Options`, `Entry`, `Flags`, `decode`. `Entry` is an option there and a line here. `Flags` holds systemd's flags there and the four switches here. `decode` resolves `\\` and `\,` there and octal escapes here.
- Structure: there, byte loops with indexes, a `Vec` of options, first match, editing, errors. Here, an iterator without allocation, last match, no editing, no errors. Both toggle a state at a quotation mark and start from default flags, which follows from the task.
- A backslash before a comma separates here and gives a finding; in both crates it does not separate.
- No table of file system types or options and no comment there resembles the ones here.

Limits: the comparison covers these files only, and is technical, not legal advice. The reviewer has now seen the code of both crates too; the later changes to `src/entry.rs` and `src/family.rs` rest on `mount(8)` and `fstab(5)`.

## Open

See "Open" in `docs/validation.md`. `tasks/fstab-audit.md` still names the old test counts and was not in the scope: now 32 unit tests, 63 integration tests, 1 doc test, 1 fuzz target. Nobody else has reviewed the changes made here.

Compile confidence: high (estimate, not a compilation result).
