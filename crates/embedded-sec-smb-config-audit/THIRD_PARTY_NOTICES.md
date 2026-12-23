# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded in `tasks/AGENT_BRIEF.md` (no NCSA text file in the archive); not checked again for this package |

No runtime dependencies.

Documentation read on 2026-12-23, not copied. The addresses are in `../../specifications/smb-config-audit.md`.

| Project | License | What was read |
|---|---|---|
| Samba | GPL-3.0 | manual page smb.conf(5) of 4.25.0 and 4.10.0; smbpasswd(5), testparm(1), vfs_widelinks(8) of 4.25.0; release notes; advisories CVE-2026-4408 and CVE-2026-4480; a page of the wiki; chapters of the book "Using Samba" that the project publishes |
| ksmbd-tools | GPL-2.0 | manual page ksmbd.conf(5) of the branch master and of 3.4.7, 3.5.0, 3.5.2, 3.5.7; README; release notes |
| Linux kernel | GPL-2.0 | documentation page of ksmbd |

Names of settings, documented values, defaults and effects are taken from there as facts. The messages of this crate are its own words.

**Not read by the author:** source code of Samba, ksmbd-tools and the kernel, and the example configurations of the projects.

**Read by the independent reviewer (reviewer-78) on 2026-12-23,** to check facts: parts of the source code of Samba 4.6.0, 4.10.0 and 4.25.0 (reading of the file, table of parameters, lists, hosts, interfaces, sessions and connections to shares), of ksmbd-tools 3.4.7, 3.5.2, 3.5.3, 3.5.7 and master (reading of the file, shares, users, connections to shares), and of `fs/smb/server` in Linux. No code, order of a table, comment or message was taken over. The changed code was written from the behaviour.
