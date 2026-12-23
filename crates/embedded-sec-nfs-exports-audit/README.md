# embedded-sec-nfs-exports-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the files with which a Linux device that you own shares directories by NFS: `/etc/exports`, `/etc/exports.d/*.exports` and `nfs.conf`. It reports who gets in, who may write, whose root stays root, how users are proven, and options that do not mean what they seem to. Every finding has a stable code, a severity, a file and a line. It opens no files, contacts no server and changes nothing.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

**A configuration without findings does not show that your files are safe.** With the usual flavour `sys`, each client says by itself which user it is. The texts also do not show the permissions of the files, nor what `exportfs` or a cluster manager has added by hand.

## Before you change a share

1. Keep a second way into the device, such as a serial console. If its root directory or your home directory comes by NFS, a mistake can lock you out.
2. Write the bracket directly behind the client. `host (rw)` gives `host` the defaults and **everybody** `rw`.
3. After the change, run `exportfs -ra`, look at messages, and read `exportfs -v`. That list is what counts.

What can break:

| Change | Effect |
|---|---|
| `root_squash` instead of `no_root_squash` | A board that starts from an NFS root needs `no_root_squash`. Use it only during development, for one address, in a network of its own, and take it out of the product |
| `all_squash` | New files belong to the anonymous user. Existing files of others may become unreadable. Set `anonuid` and `anongid` to an account made for this, never to 0 |
| `sec=krb5p` | Needs a Kerberos server, keys on every machine and clocks that agree. A device without a battery-backed clock has to get the time before it mounts. More work for the CPU |
| `xprtsec=mtls` | Needs nfs-utils 2.6.3, a kernel with TLS for NFS, `tlshd` and certificates on both sides. Certificates also need a correct clock |
| `subtree_check` | A client that has a file open can lose it when the file is renamed. A partition of its own for the share is the better way |
| `sign_fh`, or another key for it | Clients can lose their open files and have to mount again |
| `mountpoint` | Without the storage, there is no share. That is intended, but clients then see an error |
| Version 3 or UDP off | Old clients, some boot loaders and media players cannot connect any more |
| `sync` instead of `async` | Safer, and slower when writing |
| `host` in `nfs.conf` | The server may not start if the address is not there yet |

A firewall is useful next to all this. It is not a setting of this crate, since it does not make the files right.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_nfs_exports_audit::{audit_exports, FindingKind, Findings};

let text = b"/srv/data 192.168.1.10 (rw,sync)\n";
let findings: Findings<32> = audit_exports(text);
assert!(findings.contains(FindingKind::BlankBeforeBracket));
```

`examples/audit_texts.rs` audits the files of a recorder. Worked out by hand, it prints:

```text
[info] NFS-EVERY-ADDRESS: the server listens on every address
[medium] NFS-SEC-SYS: file 0, line 1: the client itself states who its user is, and nothing is encrypted
[low] NFS-SEC-SYS: file 0, line 2: the client itself states who its user is, and nothing is encrypted
[medium] NFS-BLANK-BEFORE-BRACKET: file 0, line 2: a blank stands before the bracket: its options are for everybody, the client has only the defaults
[medium] NFS-EVERYONE-READ: file 0, line 2: everybody who reaches the server may read files
[low] NFS-SEC-SYS: file 0, line 2: the client itself states who its user is, and nothing is encrypted
[low] NFS-SUBTREE: file 0, line 2: if this is not the root of a file system, clients may reach its other files; check this on the device
[medium] NFS-SHARE-NESTED: file 0, line 2: one of two shares lies inside of the other; in one file system, the weaker rights can count for both (see file 0, line 1)
review before use
```

## API

- `audit_exports::<N>(text)` audits one text without further knowledge. `audit_files::<N>(files, setup)` audits all files together. Supply them in the order in which the programs read them; in `nfs.conf`, a later file wins.
- `SourceFile::exports(name, text)` and `SourceFile::nfs_conf(name, text)`. The name is the path on the device or empty. It only decides whether the programs read such a file, and is never printed.
- `Setup::new()` knows nothing. `with_version` states the version of nfs-utils, `with_file_system_roots` the shared directories that you have checked to be the root of a file system.
- `Finding`: `severity`, `kind`, `place`, `related` (another place, such as the other of two shares), `count`. `Place` has the index of the file from 0 and the line from 1. `FindingKind::code` is the stable code, `FindingKind::item` the option or setting for the kinds that name one.
- `Findings::highest_severity` includes dropped findings. **`contains` looks at stored findings only**, so check `dropped` as well.

Paths, names, addresses, values, comments and file names do not appear in findings, `Debug` or `Display`. Findings do tell what is weak, on which line. Keep them private until that is fixed.

## Findings

The severities are this crate's own. High: everybody in reach may change files, clients get the rights of root, or a part was not evaluated. Medium: clearly weaker than necessary, or not clear. Low: a little weaker, check that it is intended. Info: worth knowing.

"Proven" means that all allowed flavours are Kerberos, or that `xprtsec=mtls` is the only policy and the stated version knows it.

### Who gets in

| Code | Severity | When |
|---|---|---|
| `NFS-EVERYONE-WRITE` | High; proven Medium | `*`, no client, `gss/...`, or a network that is as good as everybody: IPv4 lengths 0 to 7, IPv6 lengths 0 to 15 except within `fc00::/7` and `fe80::/10`, and IPv6 networks that contain `::ffff:0:0/96` |
| `NFS-EVERYONE-READ` | Medium; proven Low | the same, read-only |
| `NFS-BLANK-BEFORE-BRACKET` | High if writable, else Medium | a bracket stands alone behind a client without one |
| `NFS-PATTERN-OPEN` | High if writable, else Medium; proven one step lower | a pattern with `*` that has no fixed domain: `node*`, `*.com`, `*.co.uk`, `192.168.1.*`. Fixed are domains of two parts, except those of a country behind `ac`, `co`, `com`, `edu`, `go`, `gob`, `gov`, `mil`, `ne`, `net`, `or`, `org`; and `.lan`, `.local`, `.home`, `.internal`, `.intranet`, `.localdomain`, `.corp`, `.private` |
| `NFS-PATTERN` | Medium; proven Low | any other pattern for names |
| `NFS-PATTERN-ADDRESS` | Medium | a pattern of digits and dots |
| `NFS-NETWORK-PUBLIC` | Medium; larger than /16: High if writable. Proven: one step lower | an IPv4 network that is not private, link-local or loopback |
| `NFS-NETWORK-WIDE` | Medium if writable, else Low; public IPv6 larger than /32: High if writable, else Medium. Proven: one step lower | a private IPv4 network larger than /16, or an IPv6 network larger than /48 |
| `NFS-HOST-BITS` | Low | `192.168.1.5/24` |
| `NFS-CLIENT-NAME`, `NFS-NETGROUP` | Low | a name; `@group` |
| `NFS-GSS-CLIENT` | Medium | `gss/krb5`, `gss/krb5i`, `gss/krb5p` |
| `NFS-CLIENT-UNCLEAR` | Medium; High if writable, not proven, and perhaps everybody | not understood, such as `/33`, a mask with holes, IPv6 in brackets. Perhaps everybody: `"*"` in quotes, `*,10.0.0.5`, `0/0`, `0.0.0.0`, the mask `0.0.0.255` |
| `NFS-CLIENT-MISSING` | Medium | only a path, perhaps with default options. Judged as if for everybody |
| `NFS-OPTIONS-NO-BRACKETS` | Medium | options where a client belongs |
| `NFS-CLIENT-TWICE` | Medium; Low with the same rights | also on another line and in another file |
| `NFS-CLIENT-COVERED` | Medium | a larger network, or a pattern such as `*.lan` before `*.guest.lan`, stands earlier on the line and has other rights |

### What a client may do

| Code | Severity | When |
|---|---|---|
| `NFS-ROOT` | High for a writable network, a large network or everybody; Medium for a read-only network or one writable machine; Low for one read-only machine or the device itself. Proven: one step lower | `no_root_squash` |
| `NFS-ANONYMOUS-ROOT` | `anonuid`: like `NFS-ROOT`, but High if all users become root. `anongid`: Medium, Low for one machine | the number is 0, also as `00`, `-0`, `0x0` or 4294967296; or it is no number, such as `nobody`, which a program may read as 0 |
| `NFS-SEC-SYS` | Medium if a stated user may write, else Low (read-only, `all_squash`, the device itself) | flavour `sys`, stated or by default, without required TLS |
| `NFS-SEC-MIXED` | the same | a weak flavour next to Kerberos |
| `NFS-SEC-NONE` | the same | `none` or `null` |
| `NFS-SEC-KRB5` | Low | `krb5` or `krb5i`, without required TLS |
| `NFS-TLS-ANY-CLIENT`, `NFS-TLS-STATED-USER` | Low, Info | flavour `sys` with `xprtsec=tls`, with `xprtsec=mtls` |
| `NFS-INSECURE` | Low | `insecure`, unless only Kerberos is allowed. The limit to low ports protects little anyway |
| `NFS-ASYNC` | Low | `async`, or an nfs-utils before 1.0.1 without `sync` |
| `NFS-SYNC-DEFAULT` | Info, once with count | neither of them, and no version stated |
| `NFS-LOCKS` | Low | `no_auth_nlm`, `insecure_locks` |
| `NFS-CROSSMNT` | Low; Medium for a large network or everybody | `crossmnt` |
| `NFS-PNFS`, `NFS-SECURITY-LABEL` | Low | `pnfs`; `security_label` on a writable share |
| `NFS-REFER` | Info | `refer`, `replicas` |
| `NFS-SIGN-NO-KEY` | Medium | `sign_fh`, but the supplied `nfs.conf` has no `fh-key-file` |

### Directories

| Code | Severity | When |
|---|---|---|
| `NFS-PATH-SYSTEM` | High if writable; else Medium | `/`, `/var`, `/var/lib`, `/var/spool`; and with all that is below: `/etc`, `/root`, `/boot`, `/efi`, `/dev`, `/proc`, `/sys`, `/overlay`, `/ostree`, `/sysroot`, `/run`, `/var/run`, `/var/backups`, `/var/spool/at`, `/var/spool/cron`, and every directory `.ssh` or `.gnupg` |
| | the same | below `/var/lib`, with all that is below. Containers: `containerd`, `containers`, `docker`, `incus`, `kubelet`, `lxc`, `lxd`, `machines`, `rancher`. Packages and updates: `dpkg`, `mender`, `opkg`, `rpm`. Keys and state: `NetworkManager`, `bluetooth`, `connman`, `iwd`, `mysql`, `nfs`, `postgresql`, `private`, `samba`, `systemd`, `tailscale` |
| | High if writable; else Low | in and below `/usr`, `/bin`, `/sbin`, `/lib`, `/lib32`, `/lib64`, `/opt`, `/rom` |
| | Medium if writable; else Low | `/home`, the home directory of a user directly below it, `/tmp`, anything else below `/var` |
| `NFS-PATH-DOTS` | High | `..` in the path. Not compared with others |
| `NFS-PATH-UNCLEAR` | Medium | does not begin with `/` |
| `NFS-SUBTREE` | Low; Info with `mountpoint`, or with `sign_fh`, a key and a version that knows it | no check of the subtree (the default since 1.1.0), and the directory is neither `/` nor stated in `Setup`. **What to check:** `findmnt -T <directory>` has to show this directory as the target, and no `[...]` behind the source |
| `NFS-NO-MOUNTPOINT` | Info | below `/mnt`, `/media` or `/run/media` |
| `NFS-ROOT-OF-ALL` | Info | `fsid=0`, `fsid=root` |
| `NFS-SHARE-NESTED` | Medium; Low if both are equal; Info if the inner one is a stated root of a file system | one share lies in another |
| `NFS-SHARE-TWICE` | Low | the same directory again |

### How exports is written

| Code | Severity | When |
|---|---|---|
| `NFS-QUOTE-OPEN` | High | the line is not evaluated |
| `NFS-QUOTE`, `NFS-HASH`, `NFS-ESCAPE`, `NFS-BRACKETS`, `NFS-BLANK-IN-BRACKETS`, `NFS-CONTINUATION`, `NFS-COMMENT-CONTINUED` | Medium | the manual does not say what this means. The rest is judged |
| `NFS-CONTINUATION-END` | Low | backslash at the end of the file |
| `NFS-OPTION-UNKNOWN`, `NFS-OPTION-VALUE`, `NFS-OPTION-CONTRADICTION` | Medium | the option that protects less counts |
| `NFS-OPTION-VERSION` | Medium; Info if no version is stated | newer than the version. Without a version, only for `xprtsec` and `sign_fh` |
| `NFS-OPTION-EMPTY` | Low | `(rw,)`, `()` |
| `NFS-SEC-IN-DEFAULTS` | Low | `-sec=...`. With nfs-utils 1.3.0 of RHEL 7, `rw` of a client then had no effect (Red Hat bug 1359042). So `ro` behind `-sec=sys,rw` may have none either: it does not count here and gives `NFS-OPTION-CONTRADICTION`. Write `sec` for the client as well, in front of `ro` |
| `NFS-DEFAULTS-TWICE` | Medium | two lists that begin with `-` |

### nfs.conf

| Code | Severity | When |
|---|---|---|
| `NFS-EVERY-ADDRESS` | Info | no `host`, or one that means all |
| `NFS-VERSION-3`, `NFS-NO-VERSION-4` | Low | `vers3` is not off; `vers4` is off, and neither 4.1 nor 4.2 is switched on. With 2.8.1, 2.8.2 or no stated version also if one of them is: `nfsdctl` then turned off all of version 4 |
| `NFS-VERSION-2` | Medium; Info from 2.6.1 on, which no longer has it | `vers2` is on |
| `NFS-UDP` | Low; Info if not set and no version is stated | `udp` is on, or not set before 2.2.1 |
| `NFS-RDMA` | Info | `rdma` |
| `NFS-ROOTDIR` | Info; Medium before 2.4.1, which ignores it | `rootdir`. Paths are judged with it, before 2.4.1 without it. If no version is stated, the worse of both counts for `NFS-PATH-SYSTEM` |
| `NFS-GSSD-DNS` | Low | `avoid-dns` is off |
| `NFS-INCLUDE` | Medium | `include`. Supply that file as well: in front of this one if the line stands before the settings, behind it if the line stands after them. The finding stays |
| `NFS-CONF-LINE`, `NFS-CONF-OUTSIDE`, `NFS-CONF-NAME`, `NFS-CONF-VALUE`, `NFS-CONF-VARIABLE`, `NFS-CONF-REPEATED` | Medium | not understood; before the first section; unknown name; wrong value, or a `rootdir` of more than 256 bytes; `$NAME`; two values in one file |
| `NFS-CONF-SECTION` | Low; Medium if not written cleanly | unknown section |
| `NFS-CONF-EMPTY`, `NFS-CONF-COMMENT` | Low | no value; comment behind a value |
| `NFS-DROP-IN` | Medium if the stated version does not read the file, not judged; Low if no version is stated, judged | a file of `nfs.conf.d` (since 2.5.3) or below `/usr/etc` (since 2.7.1). `/etc/nfs.conf` itself (since 2.1.1) only with an older stated version |
| `NFS-NO-CONF` | Info | no `nfs.conf` |

### Files

| Code | Severity | When |
|---|---|---|
| `NFS-NO-FILES`, `NFS-TOO-MANY-FILES` | High | none; more than 64 |
| `NFS-FILE-TOO-LONG`, `NFS-ENCODING` | High | more than 1 MiB; NUL bytes or UTF-16. Not evaluated |
| `NFS-BYTE-ORDER-MARK`, `NFS-CARRIAGE-RETURN`, `NFS-MISLEADING-CHAR`, `NFS-LINE-TOO-LONG` | Medium | evaluated all the same |
| `NFS-NOT-UTF8`, `NFS-NAME-NOT-READ` | Low | invalid UTF-8; a name that is not read in `exports.d` or `nfs.conf.d` |
| `NFS-NOT-COMPARED` | Medium | more than 64 shares or 96 clients. All are judged, but not compared |
| `NFS-NO-SHARES` | Info | no share |

Typical texts, with version 2.8.3 and without `nfs.conf`, apart from `NFS-NO-CONF`:

| Text | Findings |
|---|---|
| `/srv/data 192.168.1.0/24(rw,sync,root_squash)` | Medium `NFS-SEC-SYS`, Low `NFS-SUBTREE` |
| `/srv/media 192.168.1.0/24(ro,all_squash)` | Low `NFS-SEC-SYS`, Low `NFS-SUBTREE` |
| `/srv/board 192.168.1.50(rw,sync,no_root_squash)` | Medium `NFS-ROOT`, Medium `NFS-SEC-SYS`, Low `NFS-SUBTREE` |
| `/srv/data 192.168.1.0/24(rw,sync,sec=krb5p)` | Low `NFS-SUBTREE` |
| `/ *(rw,no_root_squash,insecure)` | High `NFS-EVERYONE-WRITE`, `NFS-ROOT` and `NFS-PATH-SYSTEM`; Medium `NFS-SEC-SYS`; Low `NFS-INSECURE` |

`NFS-SEC-SYS` is Medium for nearly every home network, on purpose. If you trust every machine in it, and everybody who can connect one, you can accept that.

## Resource use (estimates, not measurements)

About 12 KB of stack on a 32-bit target, most of it for 96 clients, or up to twice as much if the compiler copies the tables, plus about 36 bytes per finding. No heap, no recursion. Each text is read twice. Comparisons: up to 2016 pairs of shares and 4560 pairs of clients.

## Limitations

**It judges the files, not the machine.** Not visible to it:

- options on the command line of `rpc.nfsd`, `rpc.mountd`, `exportfs` and `rpc.gssd`, which win over `nfs.conf`; shares that `exportfs` added by hand; changes by `nfsdctl`;
- permissions of the files, who has which number on which machine, the members of netgroups, what DNS answers;
- what is mounted where, also with `mount --bind`, and symbolic links in a path;
- whether the kernel supports an option, and whether `tlshd`, `rpc.gssd` or the keys work. `mtls` accepts every client whose certificate your `tlshd` trusts.

**The manuals leave much open.** This crate did not look at the source of nfs-utils and was not compared with a real server. It reports what is not documented and then takes the weaker reading. Real programs may refuse the line or the whole file instead.

- Which of two contradicting options counts, and whether a client that repeats a flavour of the defaults starts anew. exports(5) allows several lists of defaults on a line, but does not say whether they add up. This crate adds them. If a later list replaces the earlier one, what the earlier one protected is lost.
- `none` as a flavour is not in exports(5).
- `acl` and `no_acl` are in none of the manuals that were read. They are accepted without a judgement. `nohide` has no finding either.

**Not judged:**

- The sum of several networks. A few that together cover all addresses must each be larger than /16 (IPv6: /32), and then each is High if writable.
- Domains that are open to everybody and do not follow the rule for `*.co.uk` above, such as those of providers of dynamic DNS.
- Whether an earlier network or pattern hides a later one on another line or in another file, and patterns that overlap in part.
- Weaknesses of the programs themselves. Two that matter for these files: CVE-2025-12801 (fixed in nfs-utils 2.8.6: clients of version 3 could mount directories below a share past its permissions) and CVE-2011-2500 (fixed in 1.2.4: names checked with forged DNS answers). Keep nfs-utils up to date.
- Whether a host inside a network has more rights than the network. That is a usual exception.
- Ports, threads, times and other settings that have no finding above.
- `[lockd]` and `[mountd]`: names are checked, values are not. `host` does not limit every service that belongs to NFS; the manual says that lockd may still accept requests on all addresses.

## Reused crates vs. new code

No dependency. No published library was found that judges these texts; [`nfswolf`](https://crates.io/crates/nfswolf) tests running servers over the network. See `../../specifications/nfs-exports-audit.md`. For the side of the client, see `embedded-sec-fstab-audit`, for Samba `embedded-sec-smb-config-audit`.

## License

Licensed under either of MIT or Apache-2.0 at your option.

This package is not affiliated with nfs-utils or the Linux kernel.
