# Specification: embedded-sec-nfs-exports-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED (by the author, and by reviewer-95) |
| Validation | NOT_RUN |
| Owner | agent-96 |

## Problem

Embedded Linux devices such as network storage, development boards and camera
recorders share directories by NFS. `/etc/exports` decides who gets them. The format
has traps: one blank between a client and its bracket gives everybody the rights of
the bracket, names and patterns are decided by DNS, and with the usual flavour `sys`
the client states by itself which user it is.

Input: texts of the owner's own device: `/etc/exports`, files of `/etc/exports.d/`,
`nfs.conf` with its drop-in files. Output: typed findings with stable codes (`NFS-`),
severity, file index and line.

## Non-goals

- Network access, requests to a server, reading files or `/var/lib/nfs/etab`.
- Explaining how to leave a share or act as another user.
- The client side (`embedded-sec-fstab-audit`), Samba (`embedded-sec-smb-config-audit`),
  the start of services (`embedded-sec-init-service-audit`,
  `embedded-sec-systemd-unit-audit`).
- nfs-ganesha, BSD and Solaris, whose files look similar but follow other rules.

## Evidence of gap

Checked on 2026-12-23. Negative search results are not proof of absence.

In this repository, `git grep` for `/etc/exports`, `nfs.conf`, `no_root_squash`, `nfsd`
and `mountd` found only the entry in the registry and one name of a file system in
`embedded-sec-fstab-audit`, which judges the options of a client. No other crate uses
the prefix `NFS-` for its codes; `FSTAB-NFS-` belongs to that crate.

crates.io API, queries `nfs`, `nfs exports`, `etc exports`, `nfswolf`, `nfs audit`,
`nfs.conf`, `exportfs`, `nfs server config`, `nfs security`, the first 15 results each:

| Candidate | Version, licence | What it does | Missing here |
|---|---|---|---|
| [`nfswolf`](https://crates.io/crates/nfswolf) | 1.3.1 (2026-11-07), Apache-2.0 | by its description a test tool that works over the network | crates.io lists a program and no library. It needs a running server. Only description, licence and this list were looked at |
| [`nfsserve`](https://crates.io/crates/nfsserve), `nfs3_server`, `nfsembed`, `nfs-mamont`, `nessie-nfs` | 0.11.0 and others | servers | do not read these files, by their descriptions |
| [`nfs-rs`](https://crates.io/crates/nfs-rs), `nfs-crust`, `vnfs`, `nfs-v3`, `nfs-v4` | 0.13.2 and others | clients and message formats | the same |
| [`nessie-backend-zfs`](https://crates.io/crates/nessie-backend-zfs) | 0.4.4 | starts `exportfs` | the same |

The candidates of the last three rows were judged by their descriptions only.

**Decision: CREATE.** No dependency, since a reader for exactly this format is a small
part of the work.

## Sources

Read on 2026-12-23. The source code of nfs-utils, the Linux kernel, BusyBox and
nfs-ganesha was **not** opened.

| Text | Used for |
|---|---|
| [exports(5)](https://man7.org/linux/man-pages/man5/exports.5.html), state of 2026-11-18, and the editions of nfs-utils 1.2.8, 1.3.4, 2.6.2 and 2.8.3 at [manpages.debian.org](https://manpages.debian.org/) | format, clients, options, defaults and their changes |
| [exportfs(8)](https://man7.org/linux/man-pages/man8/exportfs.8.html) | default options, files of `exports.d` |
| [nfs.conf(5)](https://man7.org/linux/man-pages/man5/nfs.conf.5.html) and the editions of 2.6.2 and 2.8.3 | format, sections, names, order of files |
| [rpc.nfsd(8)](https://man7.org/linux/man-pages/man8/nfsd.8.html) and the editions of 1.3.4, 2.6.2, 2.8.3 | versions, UDP, addresses |
| [rpc.mountd(8)](https://man7.org/linux/man-pages/man8/mountd.8.html), [exportd(8)](https://man7.org/linux/man-pages/man8/exportd.8.html), [nfsd(7)](https://man7.org/linux/man-pages/man7/nfsd.7.html), [rpc.gssd(8)](https://man7.org/linux/man-pages/man8/rpc.gssd.8.html), [nfs(5)](https://man7.org/linux/man-pages/man5/nfs.5.html), nfsdctl(8) of 3.2.1 | what the daemons do, `avoid-dns`, `fh-key-file` |
| [nfsdcld(8)](https://man7.org/linux/man-pages/man8/nfsdcld.8.html), nfsdcltrack(8) | sections of `nfs.conf` that nfs.conf(5) does not list in full |
| [Change logs of nfs-utils](https://www.kernel.org/pub/linux/utils/nfs-utils/), 1.2.9 to 3.2.1, searched for single topics | first versions, comments behind values of `nfs.conf` |
| [Kernel documentation](https://docs.kernel.org/filesystems/nfs/exporting.html), "Signed Filehandles", and the administrative interfaces of nfsd | `sign_fh` needs a key |
| RFC [2623](https://www.rfc-editor.org/rfc/rfc2623), [7530](https://www.rfc-editor.org/rfc/rfc7530), [9289](https://www.rfc-editor.org/rfc/rfc9289), searched for single topics; RFC 8881 was fetched and not used | flavours, ports, TLS |
| [NFS-HOWTO, 7.7](https://tldp.org/HOWTO/NFS-HOWTO/troubleshooting.html) | the blank before the bracket |
| [Red Hat bug 1359042](https://bugzilla.redhat.com/show_bug.cgi?id=1359042) | `sec=` in the default options |

Pages of docs.redhat.com refused the request (403); only a search engine's summary of
them was seen, which says the same as the HOWTO about the blank.

## Facts

### Format of exports

- A path, then clients divided by blanks, each perhaps with options in brackets
  directly behind it. No blank is allowed between them (exports(5)). With a blank, the
  client gets the defaults and everybody the options (HOWTO).
- A word that begins with `-` has default options for the clients behind it on the line.
  A line may have several such lists. How they combine is not documented.
- `#` begins a comment. A backslash at the end continues a line. A path can stand in
  double quotes, or have `\` and three octal digits for a character.
- `exports.d`: only names that end with `.exports` and do not begin with a dot.

Not documented, so the crate reports it instead of guessing in silence: quotes in other
places, `#` in a word or in quotes, a backslash at the end of a comment, a word cut by a
continuation, blanks in brackets, text behind a bracket, a path without a client, two
options that contradict each other, the combination of two lists of defaults, what happens
to a line with an unknown option, `anonuid` with something that is no number.

With `sec=` in the defaults, nfs-utils 1.3.0 of RHEL 7 did not let a client change `ro`
to `rw` (Red Hat bug 1359042, closed without a fix). The bug does not mention the other
direction. The crate assumes that it can fail too.

### Clients

- Forms: name, address, network (`/` with a length, or a mask for IPv4), pattern with
  `*`, `?` and `[...]`, `@netgroup`, `*` alone, and the old `gss/krb5`, `gss/krb5i`,
  `gss/krb5p`.
- Several fit: host before network before pattern before netgroup before everybody,
  wherever they stand. Within one form the first on the line wins.
- `*` in a pattern also fits dots. Patterns are for names. For addresses they work "by
  accident" if the reverse lookup fails.

### Options and defaults

| Subject | Default | Changed |
|---|---|---|
| `ro` | yes | - |
| `root_squash`, `no_all_squash` | yes; anonymous is 65534 | - |
| `secure` | yes | up to kernel 4.16 also for Kerberos |
| `sync` | yes | `async` up to nfs-utils 1.0.0 |
| `no_subtree_check` | yes | `subtree_check` before 1.1.0 |
| `sec=sys` | yes | - |
| `xprtsec=none:tls:mtls` | yes | option since 2.6.3 |
| `security_label` off | yes | option since 2.1.1; early kernels had labels on |
| `sign_fh` off | yes | option since 2.9.1 |

Other first versions, from the change logs: `pnfs` 1.3.3, `reexport` 2.6.3, `read_io` and
`write_io` 3.2.1.

`sec=` starts a group. Only `ro`, `rw`, `root_squash`, `no_root_squash` and `all_squash`
may differ between groups.

The manual names `sys`, `krb5`, `krb5i` and `krb5p`. `none` is the name of `AUTH_NONE` in
RFC 2623; nfs(5) has it for clients. Whether a server takes it in `exports` is not
documented there. `null` is not in the texts either. Both are judged as "no identity".

`acl` and `no_acl` are in no manual that was read; `acl` appears in output that a change
log quotes. They are known names without a judgement.

### nfs.conf

- Sections in square brackets, `name = value`, case does not matter, quotes around a value
  are removed, an empty value is ignored, comment lines begin with `#` or `;`. Since 2.1.1
  a comment behind a value begins after a blank (change log).
- `$NAME` takes the value from `[environment]` or the environment. `include` reads another
  file.
- Order: `/usr/etc/nfs.conf`, `/usr/etc/nfs.conf.d/*.conf`, `/etc/nfs.conf`,
  `/etc/nfs.conf.d/*.conf`, a later file wins. `nfs.conf` itself since 2.1.1, drop-in files
  since 2.5.3, `/usr/etc` since 2.7.1. Options on the command line win over the files.
- `[nfsd]`: UDP off by default since 2.2.1; version 2 cannot be switched on since 2.6.1;
  versions 3 and 4 on by default; 4.0 off by default since 2.9.1. Without `host`, all
  addresses.
- `vers4=n` with `vers4.2=y`: `nfsdctl`, new in 2.8.1, took `vers4` as a switch for all of
  version 4. Since 2.8.3 the single minor version counts (change log).
- `[exports] rootdir` is put in front of all paths, since 2.4.1.
- `[nfsdcld]` has `storagedir` (nfsdcld(8)).

### Published weaknesses that no text shows

CVE-2025-12801 (fixed in 2.8.6) and CVE-2011-2500 (fixed in 1.2.4). The README names them;
the crate has no finding for them.

## Public API (sketch)

```text
SourceFile::exports(name, text), SourceFile::nfs_conf(name, text)
Version::new(major, minor, patch)
Setup::new().with_version(v).with_file_system_roots(&[..])
audit_files::<N>(&[SourceFile], &Setup) -> Findings<N>
audit_exports::<N>(text) -> Findings<N>
Finding { severity, kind, place, related, count }
```

## Invariants

- No text of the input in findings, `Debug` or `Display`.
- What is not understood gives a finding. An option that would protect does not count if
  it is not understood or needs a version that is not stated.
- Lines are in the range of the file. Results do not depend on the capacity `N` except
  for what is stored.

## Resource limits

64 files, 1 MiB for each, 64 shares and 96 clients in the comparisons. Beyond that:
`NFS-TOO-MANY-FILES`, `NFS-FILE-TOO-LONG`, `NFS-NOT-COMPARED`. Every share is judged by
itself, however many there are. `rootdir` has at most 256 bytes, since it is read again for
every share. Work is linear in the input, plus at most 2016 comparisons
of paths and 4560 of clients. No heap, no recursion.

## Error model

No `Result`. Problems with the input are findings.

## Dependencies / features

None. `alloc` and `std` are reserved by the skeleton. `proptest` for tests, `libfuzzer-sys`
for the fuzz package.

## Licensing rationale

nfs-utils and the kernel are GPL-2.0. Only documentation was read, facts were used, and no
text or example was copied. Package: MIT OR Apache-2.0.

## Threat model

The input is hostile: arbitrary bytes, any length. Goals: no panic, bounded work, no leak of
names and paths, no silent "fine" for a text that the crate cannot judge.

## Synthetic examples

```text
/srv/data 192.168.1.0/24(rw,sync)      Medium, Low: usual
/srv/data 192.168.1.10 (rw)            High: the blank gives everybody rw
/srv/data 192.168.1.*(rw)              High: also fits names
```

## Acceptance cases

- A usual export (one private network, `rw,sync,root_squash`) has no High.
- The blank before the bracket, everybody with `rw`, `/0` in every spelling, a pattern without
  a domain are High.
- `/1` networks and `*.com` count as everybody.
- `no_root_squash` is graded by who the clients are.
- `sec=krb5p` has no finding about the identity; `sec=krb5p:sys` has.
- `xprtsec=mtls` counts only with a stated version that knows it.
- A share below another one, the same client twice, a network behind a wider one are found,
  also across files where the documentation allows a statement.
- Nothing of a text with synthetic private names appears in any output.

## Validation status

NOT_RUN.
