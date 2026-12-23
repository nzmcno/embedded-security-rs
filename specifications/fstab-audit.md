# Specification: embedded-sec-fstab-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-73 |

## Problem

The owner of an embedded Linux image wants to know where the mount table weakens
the device: a writable system partition, a USB stick whose setuid programs are
honoured, a temporary file system that can fill the memory, a network share
without protection, a password that every user can read. `fstab` is easy to
misread. Of two contrary options the last one counts, `user` switches three
others on, options next to `bind` have no effect with some versions of mount, and
an option of a parent mount does not apply to a mount below it.

Input: the bytes of an `fstab`, and hints from the caller: which program reads
the file, and which sources are removable. Output: typed findings with stable
codes, severities and line numbers.

## Non-goals

- Opening files, mounting, changing the file, asking a running system.
- Mounts from other places: initramfs, scripts, systemd units and generators, the
  kernel command line (`root=`, `systemd.mount-extra=`), the credential
  `fstab.extra`, automounters.
- Boot problems (`passno`, missing directories). `findmnt --verify` and the tools
  below look at those.
- FreeBSD, Solaris, macOS and Android `fstab` files.

## Evidence of gap

Checked 2026-12-23: crates.io API queries `fstab` (32 hits), `mount-fstab`,
`fstab audit`, `filesystem-table`, `mount options`, `hardening audit mount`,
`nosuid`; GitHub searches `fstab audit`, `fstab security`, `fstab` in Rust. For
the crates in the table, `Cargo.toml` and `src/lib.rs` were opened on docs.rs, of
`mount-fstab` also `validate.rs`. Nothing was built. Negative search results are
not proof of absence.

| Candidate | Version, licence | What it does | Missing |
|---|---|---|---|
| [`fstab`](https://crates.io/crates/fstab) | 0.4.0, MIT | reads and edits the file | no judgement; needs `std` |
| [`mount-fstab`](https://crates.io/crates/mount-fstab) | 0.1.1, MIT, Rust 1.95 | reads, edits, validates | validates `passno`, repeated mount points, swap, old types and tags, and `exec` after `user`; nothing else about security; needs `std` |
| [`linuxutils-mount`](https://crates.io/crates/linuxutils-mount) | 0.2.0, MIT, Rust 1.87 | data model and system calls for mount tools | no judgement; no `no_std` attribute in `lib.rs` |
| [`filesystem-table`](https://crates.io/crates/filesystem-table) | 0.1.2, MIT | reads and writes the file | judged by its description only |
| [`reforge-systemd-fstab`](https://crates.io/crates/reforge-systemd-fstab) | 0.1.0, LGPL-2.1-or-later | flags that systemd's generator reads; `no_std` with `alloc` | no judgement; copyleft |
| [`reforge-mount-options`](https://crates.io/crates/reforge-mount-options) | 0.1.0, LGPL-2.1-or-later | splits option lists; `no_std` with `alloc` | the same |
| [mountmap](https://github.com/davidpluharik-wq/mountmap) | GitHub only, MIT | Python tool, audits fstab and mount units offline | by its README mostly boot hazards; not a library |
| [Lynis](https://github.com/CISOfy/lynis) | GPL-3.0 | shell tool for a running system; has file system tests | its source was not opened; its web page has no description of the test for mount options |

Decision: **CREATE**. The gap is a library without `std` that judges mount options
for security by mount point and type, says what depends on the reader of the file,
and repeats nothing from the input. A parser is a small part of it, and none of
the parsers works without allocation.

## Sources

Read on 2026-12-23, not copied:

- man7.org: `fstab(5)`, `mount(8)`, `swapon(8)` (util-linux 2.43 development
  version), `mount(2)`, `getmntent(3)`, `tmpfs(5)`, `proc(5)`, `ext4(5)`
  (man-pages 6.20 and e2fsprogs), `nfs(5)`, `mount.cifs(8)`, `sshfs(1)`,
  `mount.fuse3(8)`, `ssh_config(5)`, `systemd.mount(5)` and
  `systemd-fstab-generator(8)` (systemd 263~rc3).
- docs.kernel.org (7.4): tmpfs, proc, devpts, vfat, exfat, ntfs3, overlayfs, 9p,
  debugfs, ftrace, functionfs, ubifs, f2fs, xfs, cifs usage.
- Read by reviewer-75: `ecryptfs(7)`, `curlftpfs(1)` and `s3fs(1)` on manpages.debian.org.
- btrfs(5), mount.ceph(8), the help text of BusyBox `mount` on busybox.net.
- Search results, not opened: the comment in Buildroot's skeleton `fstab` that
  tmpfs starts with mode 1777 and ramfs with 0755; BusyBox configuration text that
  a build without `FEATURE_MOUNT_FLAGS` knows only `ro`, `rw` and `remount`; `user`
  in BusyBox depends on the build; reports that `hidepid` breaks systemd-logind and
  polkit.
- Not opened: `findmnt(8)`. Its use in the README is general knowledge.

**Source code seen.** While the candidates were compared, parts of
`reforge-systemd-fstab` and `reforge-mount-options` were displayed. They are LGPL
and adapted from systemd and util-linux. Nothing was taken from them; the rules
below rest on the manual pages. On 2026-12-23 reviewer-75, who did not write the
package, compared `src/text.rs`, `src/entry.rs` and `src/family.rs` with `src/lib.rs`
of both crates and found nothing copied or closely followed. See
`reports/reviewer-75.md`.

Marked below with (G): general knowledge that no source above confirms.

## Syntax

| Case | Documented | This crate |
|---|---|---|
| Fields | separated by blanks and tabs | the same |
| Comment | a line that starts with `#` | also after leading blanks (G). A `#` later in the line is not a comment: finding |
| Escapes | `\040`, `\011` in `fstab(5)`; also `\012`, `\134`, `\\` in `getmntent(3)` | every `\` with three octal digits up to `\377` is decoded in all four fields; others than the five documented ones give a finding |
| Missing options | allowed for mount(8) | judged as `defaults`, and a finding |
| Fewer than three fields, mount point without `/` | not described | finding, not judged |
| Fifth and sixth field | numbers | anything else, or a seventh field: finding, the options are judged |
| Comma in quotation marks | does not separate, `mount(8)` | the same; a finding unless the reader is util-linux or systemd |
| Open quotation mark, backslash before a comma | not described | finding |
| Long lines | glibc uses a buffer (G) | finding above 1024 bytes, a limit of this crate; judged in full |
| NUL byte | not described | High finding; the line is judged up to the byte |
| Carriage return at the end | not described | finding; judged without it |
| Order | mount and fsck go through the lines in order | the same; systemd orders by path |

## Options

- The last of two contrary options wins (`mount(8)`). A protection that a later
  option switches off gives a finding.
- `defaults` stands for rw, suid, dev, exec, auto, nouser, async. `fstab(5)` says
  that mount has no built-in set, so a late `defaults` is taken as without effect,
  and gives a finding, because the list in `mount(8)` can be read otherwise.
- `user` and `users` imply noexec, nosuid, nodev; `owner` and `group` imply nosuid
  and nodev; later options override. BusyBox does not document this, so the
  protections count only if the reader is util-linux or systemd.
- `user=NAME` is no permission to mount.
- `bind`: util-linux applies options of the same line since 2.27, with a second
  system call. Before, and by `mount(2)` alone, they are ignored. A bind mount
  keeps the options of the mount that it shows. A bind remount clears those that it
  does not repeat (`mount(2)`), so applied options replace them here.
  `rbind` does not pass options on to the mounts below, unless `=recursive` is used,
  which is experimental.
- `ro=vfs|fs|recursive` counts as `ro`, `nosuid=recursive` as `nosuid`, only for
  util-linux from 2.27 and systemd. `recursive` came with 2.39, the layers `vfs` and `fs`
  with 2.41 and only for `ro` and `rw`. Other values and other readers: unclear, and the
  switch does not count.
- `remount`: the kernel resets the switches that are not repeated. The line is judged on
  its own. Whether a reader applies it at start is not documented, so it does not
  correct an earlier line.
- The original of a bind mount: for readers that go by lines, the last earlier line that
  covers the source, or `/`; for systemd, the longest mount point in any line (G: it
  orders the bind mount after it). Options of a mount with `noauto` do not count.

## Where a mount belongs

By mount point: root, system, configuration, boot, shared temporary, run-time,
devices, data, removable, other. By type or source: optical media, network. By the
caller: removable. A bind mount takes the place of its original if that is removable or
remote. `Place` in the finding says which of these it was, and so how
sure it is. `/mnt` and `/media` are "usually" for removable media.

FAT and exFAT store neither setuid bits nor device nodes (G), so missing `nosuid`
and `nodev` are not reported for them.

## Types

- **tmpfs**: without `size` or `nr_blocks` half of the memory; 0 removes the limit.
  The root directory has mode 1777 unless `mode` says otherwise. ramfs has no
  limit.
- **FAT, NTFS**: rights come from `umask`, `fmask`, `dmask`, `uid`, `gid`, by default
  from the process that mounts. If `umask` follows `fmask`, the weaker one is judged.
- **proc**: `hidepid` 0/off, 1/noaccess, 2/invisible, 4/ptraceable.
- **devpts**: mode 0600 by default.
- **debugfs**: only root by default. Mounting it also mounts tracefs.
- **overlay**: read-only without `upperdir`.
- **NFS**: `sec` is negotiated if missing; only krb5i protects the content, only krb5p
  encrypts; `xprtsec=tls|mtls` encrypts the transport. Without `vers` the client
  goes down until the server agrees. Versions 2 and 3 use side protocols without
  authentication. `soft` and UDP can corrupt data.
- **SMB**: default version is 1.0 before Linux 4.13, 3.0 up to 4.13.5, then 2.1 or
  later. `seal` encrypts, `sign` or a `sec` that ends in `i` signs. `noperm` opens
  files to other local users; `multiuser` implies it but gives every user a login.
- **FUSE**: `allow_other` lifts the restriction to the owner; `default_permissions`
  makes the kernel check rights. `mount.fuse3(8)` says nosuid and nodev are the
  default, "which can only be overridden by a privileged user". `fstab` is read by
  root, so the crate does not rely on it.
- **`PROGRAM#SOURCE`** with the type `fuse` is an old form of `fuse.PROGRAM`. `fstab(5)`
  calls it deprecated.
- **sshfs**: takes options of ssh. `StrictHostKeyChecking=no` accepts changed keys.
- **dm-verity**: `verity.*` options of mount since util-linux 2.35. `x-systemd.verity`,
  named in the task, is not in `systemd.mount(5)` of version 263 and counts as
  unknown.

## Public API (sketch)

```rust,ignore
pub fn audit<const N: usize>(text: &[u8], context: &Context<'_>) -> Findings<N>;

struct Context<'a> { reader: Reader, removable: &'a [&'a [u8]] }
enum Reader { Unknown, UtilLinux, UtilLinuxBefore2_27, BusyBox, Systemd }
struct Finding { severity, kind, line, related, count }
```

There is no public parsed table: it would hold host names and passwords.

## Finding codes

The README has the table with severities and conditions. It is the reference.

## Invariants

- No panic on any input, no recursion, no allocation.
- One pass over the text, and further walks for repeated mount points, bind sources,
  upper layers and hints. They share a budget that is paid before each walk. If it is
  used up, there is a High finding.
- No output contains text from the input.
- `len + dropped` is the number of findings.
- An option, value, type or line that is not understood has a finding.

## Resource limits

See the README. Estimates, not measurements.

## Error model

No error type. Whatever cannot be read is a finding.

## Dependencies / features

None at runtime. `alloc` and `std` exist per repository skeleton and change
nothing. Dev: `proptest = "1"`. Fuzz: `libfuzzer-sys = "0.4"`.

## Licensing rationale

Own code from the behaviour described above. Names of options and types are facts.
MIT OR Apache-2.0. For the comparison with two LGPL crates see "Source code seen".

## Threat model

- Hostile text: bounded, no panic, nothing of it is echoed.
- Leakage: device names, paths, hosts, users, passwords. What remains visible: which
  kinds of mounts the file has and where, and that a line holds a password.
- A wrong "fine": known gaps are listed in the README.

## Synthetic examples

`tests/typical.rs` and the README. Addresses are from documentation ranges.

## Acceptance cases

Every finding present and absent, the rows of the syntax table, contrary options in
both orders, every reader for `bind` and `user`, repeated and nested mount points,
spellings of a path, output searched for values of the input, no panic on arbitrary
bytes.

## Validation status

NOT_RUN.
