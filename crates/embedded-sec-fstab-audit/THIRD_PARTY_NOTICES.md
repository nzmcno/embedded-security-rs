# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded in `tasks/AGENT_BRIEF.md` (no NCSA text file in the archive); not checked again for this package |

No runtime dependencies.

Read for facts, not copied: manual pages of util-linux, systemd, man-pages, e2fsprogs, nfs-utils, cifs-utils, sshfs, libfuse and OpenSSH, ecryptfs-utils and curlftpfs, documentation of the Linux kernel, btrfs and Ceph, the help text of BusyBox. Versions are in `../../specifications/fstab-audit.md`.

Source code displayed while candidates were compared, not copied:

| Crate | Version | License as stated on crates.io |
|---|---|---|
| `reforge-systemd-fstab` | 0.1.0 | LGPL-2.1-or-later, adapted from systemd |
| `reforge-mount-options` | 0.1.0 | LGPL-2.1-or-later, adapted from util-linux |
| `mount-fstab` | 0.1.1 | MIT |
| `fstab` | 0.4.0 | MIT |

Because of the first two, reviewer-75 compared `src/text.rs`, `src/entry.rs` and `src/family.rs` with `src/lib.rs` of both on 2026-12-23, as docs.rs shows them: structure, names, order, constants and comments. Nothing copied or closely followed was found. Details are in `../../reports/reviewer-75.md`. The reviewer wrote changes to `src/entry.rs` and `src/family.rs` after that comparison; they rest on the manual pages. This is a technical comparison, not legal advice. The other two crates were not compared.

Names of file system types and options are quoted as facts.
