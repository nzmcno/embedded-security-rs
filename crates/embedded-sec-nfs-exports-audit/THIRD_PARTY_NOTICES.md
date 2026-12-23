# Third-party notices

No runtime dependencies.

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |

## Read, not copied

Read on 2026-12-23. **The source code of nfs-utils, the Linux kernel, BusyBox and nfs-ganesha was not opened.**

| Text | License | Used for |
|---|---|---|
| Manual pages of nfs-utils at man7.org (state of 2026-11-18): exports(5), exportfs(8), nfs.conf(5), nfs(5), nfsd(7), rpc.nfsd(8), rpc.mountd(8), exportd(8), rpc.gssd(8); at manpages.debian.org: exports(5) of 1.2.8, 1.3.4, 2.6.2 and 2.8.3, nfs.conf(5) and rpc.nfsd(8) of several versions, nfsdctl(8) of 3.2.1 | part of nfs-utils, GPL-2.0 | format, options, defaults, versions |
| Change logs of nfs-utils releases at kernel.org | part of nfs-utils | first versions of options |
| docs.kernel.org: pages on exporting file systems, on the administrative interfaces of nfsd, and on kernel parameters | GPL-2.0 | signed handles, shares of subdirectories |
| RFC 2623, 7530, 9289 | IETF Trust | flavours, ports, TLS |
| NFS-HOWTO, section 7.7, at tldp.org | see there | the blank before the bracket |
| Red Hat bug 1359042 | - | `sec=` in the default options |
| Entries of crates.io, among them `nfswolf` 1.3.1 (Apache-2.0): description, license and kind of targets only | - | search for existing crates |

Read in addition for the independent review on 2026-12-23: nfsdcld(8) and nfsdcltrack(8) at man7.org (part of nfs-utils, GPL-2.0), for names of settings; a post of the mailing list linux-nfs that Red Hat bug 1359042 links to; entries of the National Vulnerability Database for nfs-utils.

A search engine's summary quoted one line of a program of nfs-utils, about a bracket without an end. The file itself was not opened, and nothing here is based on that line. The change logs consist of commit messages, a few of which quote single lines of source code or compiler warnings. Nothing was taken from those lines.

No text, comment or example was copied from any of them. Names of options, settings and sections, their defaults and version numbers are quoted as facts. The example texts in this package were written for it.
