# embedded-sec-fstab-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the mount table of your own firmware image. Give it the text of `/etc/fstab`. It reports setuid programs and device nodes on media and data partitions, writable system partitions, temporary file systems that can fill the memory, open kernel interfaces, network shares without protection, and passwords in the file. Every finding has a stable code, a severity and, where there is one, a line number. It opens no files, mounts nothing and changes nothing.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

The rules follow the manual pages of util-linux 2.43, systemd 263 and the kernel documentation of 7.4, and the help text of BusyBox.

## What to know about mount options

- **`noexec` does not stop scripts.** It stops the direct start of a program. An interpreter such as `sh` still reads a script from there.
- **A read-only mount can be made writable by root.** `ro` helps against accidents, against programs without root rights, and against wear. It is no proof that content is unchanged; dm-verity is.
- **`nosuid` also switches off file capabilities.**
- **The last of two contrary options counts.** `nosuid,suid` allows setuid programs. Put `defaults` first.
- **Options of a parent do not apply below.** With `/data` as `nosuid` and a second partition at `/data/b`, the second line needs its own `nosuid`.
- **Options next to `bind` depend on the reader.** util-linux applies them since 2.27, in a second step. The kernel alone ignores them. For other readers, add a second line with `remount,bind,...` and check the result. The crate still judges the first line on its own.
- **A `remount` line replaces the switches.** `remount,bind,rw` takes away a `nosuid` that it does not repeat.
- **A small BusyBox may know only `ro`, `rw` and `remount`.** Its help text lists `nosuid`, `nodev` and `noexec`, but they depend on the build. The crate counts them. Check with `mount` or `/proc/self/mountinfo` on the device.
- **`user` brings `nosuid,nodev,noexec` with util-linux.** The help text of BusyBox does not say so. Write them out.
- **An `fstab` is not the whole story.** An initramfs, units, scripts, the kernel command line and, with systemd, the credential `fstab.extra` can mount too. `/proc/self/mountinfo` on the running device shows the result.

## Before you change an `fstab`

A mistake can leave the device without a working start.

1. Have a second way in, such as a serial console, and a known good image. Try the change on a device within reach first.
2. Check the text with `findmnt --verify --tab-file FILE` where util-linux is available.
3. Try options on the running device with `mount -o remount,...` before you write them down. A restart then brings back the old state.
4. Before you make a system partition read-only, find out what writes there: logs, network settings, SSH host keys, the update program.
5. Do not add `nodev` to `/dev`, or `noexec` to places with programs, libraries or hooks. Package managers and updaters sometimes start programs from `/tmp` or `/var`.
6. `nofail` lets the device start if a partition is missing. It then runs without that partition and its options, and may write its data to the file system below.
7. `hidepid` can break systemd-logind, polkit and monitoring. Test before you use it.
8. If a password was in the file, change it. Taking it out does not make old images forget it.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_fstab_audit::{audit, Context, FindingKind, Findings, Reader};

let text = b"/dev/mmcblk0p2 / ext4 defaults 0 1
tmpfs /tmp tmpfs defaults 0 0
";
let findings: Findings<32> = audit(text, &Context::new(Reader::BusyBox));
assert_eq!(findings.contains(FindingKind::SystemWritable), Some(true));
```

`examples/audit_fstab.rs` has these two lines, a card and a share. The first five of its 15 findings, worked out by hand:

```text
[medium] FSTAB-SYSTEM-WRITABLE: line 1: programs, configuration or boot files are mounted writable
[low] FSTAB-SIZE-BY-DEFAULT: line 2: no size; can take half of the memory
[medium] FSTAB-SUID-ALLOWED: line 2: setuid programs and file capabilities keep their effect (directory where every user can write)
[low] FSTAB-DEV-ALLOWED: line 2: device nodes work (directory where every user can write)
[low] FSTAB-EXEC-ALLOWED: line 2: programs can be started (directory where every user can write)
```

## API

- `audit::<N>(text, &context)` returns up to `N` findings.
- `Context::new(reader)` says which program reads the file: `UtilLinux`, `UtilLinuxBefore2_27`, `BusyBox`, `Systemd` or `Unknown`. With `Unknown`, protections that depend on the reader do not count.
- `Context::with_removable(&[...])` names sources that can be taken out or exchanged, as in the first field. A name that is not in the text gives a finding.
- `Finding`: `severity`, `kind`, `line`, `related` (another line that has part in it), `count`. `FindingKind::code` is the stable code.
- `Place` in the first three kinds of protections says what the mount is for and how that is known.
- `Findings::highest_severity` includes dropped findings. `contains` returns `None` if the kind is not stored but may be among the dropped ones.

Devices, paths, hosts, users and passwords do not appear in findings, `Debug` or `Display`. Findings do tell where the weak lines are. The text that you pass in still holds its secrets. The crate does not erase it.

## Findings

The severities are this crate's own. High: a secret in the text, a way to more rights, system files that are used although a check failed, or a part of the input was not evaluated. Medium: clearly weaker than necessary, not effective as written, or not judged. Low: unusual or a little weaker, check that it is intended. Info: worth knowing.

### Text

| Code | Severity | When |
|---|---|---|
| `FSTAB-UTF16` | High | UTF-16 byte order mark; nothing was evaluated |
| `FSTAB-NUL` | High | NUL byte; the rest of the line was not evaluated |
| `FSTAB-WORK-LIMIT` | High | too many lines or hints; not all were compared with each other |
| `FSTAB-BYTE-ORDER-MARK` | Medium | UTF-8 byte order mark; it becomes a part of the first field |
| `FSTAB-MISLEADING-CHAR` | Medium | control, invisible or text direction character, or a no-break space, also in comments |
| `FSTAB-CARRIAGE-RETURN` | Medium, count | lines that end with a carriage return. Judged without it |
| `FSTAB-LONG-LINE` | Medium | more than 1024 bytes, a limit of this crate. Judged in full |
| `FSTAB-LINE-MALFORMED` | Medium | fewer than three fields, or a mount point without `/` at the start. Not judged |
| `FSTAB-EXTRA-TEXT` | Medium | the fifth or sixth field is no number, or there is a seventh. A comment behind the entry, or a blank in the options |
| `FSTAB-UNUSUAL-ESCAPE` | Medium | a backslash other than `\040`, `\011`, `\012`, `\134`, `\\` |
| `FSTAB-OPTIONS-UNCLEAR` | Medium | open quotation mark, backslash before a comma; comma in quotation marks unless the reader is util-linux or systemd |
| `FSTAB-PATH-UNCLEAR` | Medium | `..` in the mount point |
| `FSTAB-VALUE-UNCLEAR` | Medium, count | an option that is judged has no value or one that is not understood. Also `nosuid=recursive`, `ro=vfs` and the like, unless the reader is `UtilLinux` or `Systemd`; they do not count then |
| `FSTAB-OPTION-NOT-JUDGED` | Medium, count | can matter and is not judged: `context` and relatives, `X-mount.idmap`, `X-mount.owner`, `X-mount.group`, `x-systemd.graceful-option`, `helper`, `userxattr`, `metacopy`, `redirect_dir`, `ssh_command`, `no_contain_symlinks` and a few more |
| `FSTAB-OPTION-UNKNOWN` | Low, count | not known for this type, for example a typing error |
| `FSTAB-OPTIONS-MISSING` | Low | no fourth field; judged like `defaults` |
| `FSTAB-HINT-UNUSED` | Info, count | sources in `removable` that are not in the text |

### Passwords

| Code | Severity | When |
|---|---|---|
| `FSTAB-CREDENTIAL-IN-OPTIONS` | High, count | `password`, `pass`, `secret`, any name with `passw` or `passphrase`; for SMB also `username=NAME%PASSWORD`, for curlftpfs and other network types `user=NAME:PASSWORD`, for eCryptfs `key=...passwd=PASSWORD` |
| `FSTAB-CREDENTIAL-IN-SOURCE` | High | `NAME:PASSWORD@` before the host |
| `FSTAB-CREDENTIAL-IN-COMMENT` | Medium | a password option, or a source with `//` and a password, in a comment or a malformed line |
| `FSTAB-PASSWORD-EMPTY` | Medium, count | such an option without a value |
| `FSTAB-CREDENTIAL-FILE` | Info, count | `credentials`, `secretfile` and similar. Check who can read the file |

### Protections

| Code | Severity | When |
|---|---|---|
| `FSTAB-SUID-ALLOWED`, `FSTAB-DEV-ALLOWED`, `FSTAB-EXEC-ALLOWED` | see the next table | the protection is missing or switched off |
| `FSTAB-USER-MOUNT-SUID` | High | ordinary users may mount, with an explicit `suid` or `dev` |
| `FSTAB-USER-MOUNT` | Low | `user`, `users`, `owner` or `group` |
| `FSTAB-IMPLIED-UNCERTAIN` | Low | their protections do not count, because the reader is BusyBox or not known |
| `FSTAB-OPTION-CANCELLED` | Medium, count | a later option switches a protection off |
| `FSTAB-DEFAULTS-LATE` | Low | `defaults` after a protection. The crate assumes that the protection stays |
| `FSTAB-BIND-OPTIONS-IGNORED` | Medium | protections next to `bind` without `remount`, unless the reader is `UtilLinux` or `Systemd`. The protections are then not reported as missing as well |
| `FSTAB-RBIND-INCOMPLETE` | Low | protections next to `rbind` without `=recursive` |

| Mount point | `nosuid` | `nodev` | `noexec` |
|---|---|---|---|
| `/` | - | - | - |
| `/usr`, `/bin`, `/sbin`, `/lib*`, `/opt`, `/rom`, `/system`, `/vendor` | - | Low | - |
| `/etc` | Low | Low | - |
| `/boot`, `/efi`, `/run` | Low | Low | Low |
| `/dev` | Low | - | - |
| `/tmp`, `/var/tmp`, `/dev/shm`, `/run/lock` | Medium | Low | Low |
| `/home`, `/root`, `/var`, `/srv`, `/data`, `/userdata`, `/overlay`, `/persist` | Medium | Low | Low |
| `/media`, `/mnt`, `/run/media`, `/cdrom`, `/floppy` | Medium | Medium | Low |
| anything else | Low | Low | Info |

Directories below count like the ones named. A network source, a disc, or a source that the caller states as removable, raises `nosuid` and `nodev` to Medium where the table asks for them, and `noexec` to Low. `/dev` stays as it is. A bind mount counts like the mount that it shows if that one is from outside or on a mount point for removable media. Kernel interfaces, FAT and exFAT (for `nosuid` and `nodev`) are left out.

### Writable, hidden or missing

| Code | Severity | When |
|---|---|---|
| `FSTAB-SYSTEM-WRITABLE` | Medium; Low for `/etc`, `/boot` and in memory | no `ro` on `/`, on a directory with programs, on `/etc` or `/boot`. Not for squashfs, erofs, cramfs, romfs, discs |
| `FSTAB-OVERLAY-WRITABLE` | the same; Low if the upper layer is on a tmpfs of an earlier line, or of any line for systemd | an overlay with `upperdir` there |
| `FSTAB-HIDDEN-BY-LATER` | Medium | a later line mounts over a directory above. Not for systemd, which orders by path |
| `FSTAB-MOUNT-POINT-REPEATED` | Low | an earlier line has the same mount point |
| `FSTAB-REMOUNT` | Info | the line changes a mount. The earlier line is still judged on its own |
| `FSTAB-MAY-BE-ABSENT` | Info | `noauto` or `nofail` on a system, boot, run-time or temporary directory |
| `FSTAB-ROOT-NOT-IN-TEXT`, `FSTAB-TMP-NOT-IN-TEXT` | Info | no line for it here. It can still be mounted from elsewhere |

### Types on the device

| Code | Severity | When |
|---|---|---|
| `FSTAB-TYPE-UNKNOWN` | Medium; Low for FUSE with a program that is not known | only general rules were applied |
| `FSTAB-TYPE-OPEN` | Low | `auto` or a list |
| `FSTAB-KERNEL-NOT-JUDGED` | Info | sysfs, cgroup, bpf, securityfs, functionfs and others |
| `FSTAB-SIZE-UNLIMITED` | Medium | tmpfs with `size=0` or `nr_blocks=0`; ramfs |
| `FSTAB-SIZE-BY-DEFAULT` | Low | tmpfs without a size: half of the memory, for each such mount |
| `FSTAB-SIZE-LARGE` | Low | more than 50 percent. A size in bytes is not compared with the memory |
| `FSTAB-INODES-UNLIMITED` | Low | `nr_inodes=0` |
| `FSTAB-MODE-OPEN` | Medium | tmpfs, ramfs or devtmpfs: everybody can write, without the sticky bit |
| `FSTAB-MODE-SHARED` | Medium on system, boot and run-time directories, else Low | mode 1777, stated or by default, outside the shared temporary directories |
| `FSTAB-TERMINALS-OPEN` | Medium; Low for group write without `gid` | mode of devpts |
| `FSTAB-PROCESSES-VISIBLE`, `FSTAB-PROCESSES-VISIBLE-TO-GROUP` | Info | proc without `hidepid`, or with an exempt group |
| `FSTAB-DEBUG-MOUNTED` | Medium for debugfs; Low for tracefs, configfs | mounted at all |
| `FSTAB-DEBUG-OPEN` | High for debugfs and all users, else Medium | `mode`, `uid` or `gid` opens it |
| `FSTAB-USB-INTERFACE` | Low | usbfs |
| `FSTAB-USB-OPEN` | Medium | everybody can write to devices or endpoints |
| `FSTAB-MASK-OPEN` | Medium | FAT, NTFS or SMB: everybody can write files or directories |
| `FSTAB-MASK-MISSING` | Low | FAT, NTFS: files or directories without a mask |
| `FSTAB-OWNER-NOT-ROOT` | Medium | FAT, NTFS on a system or boot directory with another `uid` or `gid` |
| `FSTAB-ERRORS-CONTINUE`, `FSTAB-ACL-OFF` | Low | `errors=continue`, `noacl` |
| `FSTAB-VERITY-UNCERTAIN` | Medium | `verity.*` options without hash device or root hash, or a reader other than `UtilLinux` and `Systemd` |
| `FSTAB-VERITY-IGNORED` | High for `/`, programs, `/etc` and `/boot`, else Medium | `verity.oncorruption=ignore` |
| `FSTAB-INTEGRITY-STATED` | Info | dm-verity, or `auth_key` of UBIFS. Whether hash and key are right was not checked |
| `FSTAB-DEVICE-MAPPER`, `FSTAB-SWAP-PLAIN` | Info | encryption is not visible in the text |

### Network and FUSE

| Code | Severity | When |
|---|---|---|
| `FSTAB-NFS-UNPROTECTED` | Medium; High for `/` and directories with programs | `sec` missing, or `sys` or `none` in it, and no TLS |
| `FSTAB-NFS-PARTLY-PROTECTED` | Low | the same with TLS, or `krb5`, `krb5i` without TLS |
| `FSTAB-NFS-VERSION` | Low | version 2 or 3, or none stated and the type is not `nfs4` |
| `FSTAB-NFS-UNRELIABLE` | Low | `soft`, `softerr`, UDP, `nolock`, `local_lock` |
| `FSTAB-NFS-UNPRIVILEGED-PORT` | Low | `noresvport` |
| `FSTAB-SMB-VERSION-OLD`, `FSTAB-SMB-GUEST`, `FSTAB-SMB-LOGIN-WEAK` | Medium | `vers=1.0`; `guest`; `sec` with `none`, `ntlm`, `ntlmi`, `lanman` |
| `FSTAB-SMB-NO-PERMISSIONS` | Medium | `noperm` without `multiuser` |
| `FSTAB-SMB-VERSION-OPEN`, `FSTAB-SMB-NOT-ENCRYPTED`, `FSTAB-SMB-NOT-SIGNED` | Low | no `vers`, unless the type is `smb3`; no `seal`, or a version below 3; no `sign`, `seal` or `sec` that signs |
| `FSTAB-HOST-KEY-NOT-CHECKED` | Medium | sshfs with `StrictHostKeyChecking=no`, or `/dev/null` as list of known hosts |
| `FSTAB-HOST-KEY-FIRST-USE` | Low | `accept-new` |
| `FSTAB-SSH-BYPASSED` | Medium | `directport`, `vsock`, `passive`, `ssh_protocol=1` |
| `FSTAB-ALLOW-OTHER` | Medium; Low with `default_permissions` | FUSE |
| `FSTAB-9P-UNPROTECTED` | Medium | 9P over TCP, which is the default, or RDMA |
| `FSTAB-9P-SHARED-ACCESS` | Low | `access=any` |
| `FSTAB-NETWORK-NOT-JUDGED` | Medium | Ceph, GlusterFS, WebDAV, S3 and others, also in the old form `s3fs#SOURCE` with the type `fuse` |
| `FSTAB-HOST-SHARE` | Info | virtiofs, vboxsf and similar |

Typical tables, from `tests/typical.rs`:

| Table | Findings |
|---|---|
| Plain image, tmpfs without options | 3 Medium, 8 Low, 3 Info |
| squashfs root, protected data, card and temporary directories | none |
| Gateway with an SMB 1 share and debugfs | 1 High, 5 Medium, 3 Low |

## Resource use (estimates, not measurements)

About 1 KB of stack and 24 bytes per finding, more if the compiler copies the result. About 15 KB of tables in flash on a 32-bit target. No heap, no recursion. Every entry is compared with all lines. These walks together read at most 8 MB, and one with paths of 64 bytes or more counts several times; then `FSTAB-WORK-LIMIT` appears. A file of 4 KB can use about 1900 walks. Each byte is looked at many times, so on a microcontroller the full limit can take seconds or longer. Do not run the audit in a task with a deadline.

## Limitations

**It judges the text, not the device.** Not visible to it: other places that mount, rights and content of the files, credentials files, `/etc/crypttab`, whether a device exists, defaults stored in a superblock (`errors`, `acl`), kernel version, and build options of BusyBox.

**It can report too much:**

- A directory name is a hint. `/mnt` can be a fixed disk.
- With protections in a `bind` line that are applied, options of the original mount no longer count, since `mount(2)` replaces them. Newer versions of mount may keep them.
- `mount.fuse3(8)` says that `nosuid` and `nodev` are the default for FUSE. The crate still asks for them.
- A line that a later `remount` line corrects is judged as if it stood alone: a writable `/` before `remount,ro`, or a `bind` line before `remount,bind,nosuid`. Whether a reader applies such a line at start is not documented. The other direction is reported: a `remount` line that takes a protection away has its own findings.
- A bind mount of FAT or of a read-only image is judged like one of a disk.
- With `bind` alone, the options of the original count only if it is certain that it is mounted by then: not for a later line, `noauto`, or another bind mount. For systemd the order of lines does not matter.

**It can miss:**

- `nosuid`, `nodev` and `noexec` that a small BusyBox does not know count as protections.
- A bind mount of a bind mount is judged by its own mount point; that the first original was removable or remote is not seen. The line of that original has its own findings.
- An `x-systemd.*` option for a reader other than systemd has no effect. That is not reported.
- With `sharecache`, the default, a second NFS mount of the same export takes the options of the first.
- Values of options that have no rule, such as `uid=` outside of system directories.
- Paths are compared as written. Symbolic links, such as `/var/run` to `/run`, are not resolved, and `..` is not either.
- `noexec`, `nosuid` and `nodev` on mounts below an `rbind` source.
- Several tmpfs that together exceed the memory. Each is judged alone.
- Whether a removable file system can attack the kernel by its format. No option prevents that.

UTF-16 without a byte order mark gives `FSTAB-NUL`, not `FSTAB-UTF16`.

## Reused crates vs. new code

No runtime dependencies. `fstab`, `mount-fstab`, `linuxutils-mount` and `filesystem-table` read or edit the file with `std`; `mount-fstab` also checks a few rules. None judges options by mount point without `std`. See `../../specifications/fstab-audit.md`, also for the licence review.

## License

Licensed under either of MIT or Apache-2.0 at your option.

This package is not affiliated with util-linux, BusyBox, systemd or the Linux kernel.
