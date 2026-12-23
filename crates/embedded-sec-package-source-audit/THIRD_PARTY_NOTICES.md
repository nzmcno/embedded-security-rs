# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded in `tasks/AGENT_BRIEF.md` (no NCSA text file in the archive); not checked again for this package |

No runtime dependencies.

Read for facts, not copied:

- apt (GPL-2.0-or-later): manual pages sources.list(5), apt.conf(5), apt-secure(8), apt-get(8), apt_auth.conf(5) and those of the transports, and the index of options in `doc/examples/configure-index`.
- dpkg (GPL-2.0-or-later): manual page dpkg(1).
- unattended-upgrades (GPL-2.0-or-later): README.
- Debian Policy, section 5.1.
- opkg of the Yocto Project (GPL-2.0-or-later): manual pages, change log, README, messages of commits.
- opkg of OpenWrt (GPL-2.0) and OpenWrt: messages of commits, an advisory, mails of the developer list, the default files `opkg.conf`, `customfeeds.conf` and `customfeeds.list`.
- Yocto Project: manual.
- apk-tools (GPL-2.0-only): manual pages apk(8), apk-repositories(5), apk-keys(5), apk-world(5), messages of commits.
- `apt-sources` 0.3.3 (Apache-2.0), `oma-apt-sources-lists` 0.9.8 (MIT), `reforge-lintian-apt` 0.1.0 and `reforge-apt-signed-by` 0.1.0 (GPL-2.0-or-later): README or front page of the documentation, and dependencies, for the comparison in the specification.

No source file of apt, opkg or apk-tools was opened. Some lines were seen without looking for them: a few lines of a patch to opkg in a mail, entries of the option table of opkg quoted by a web search, and small changes to packaging files of OpenWrt and to a Python file of OpenEmbedded next to commit messages. No code was taken from them, but one name was: `no_check_certificate` as an option of opkg is known only from such a quotation and from the argument in a commit message. The README says that it is uncertain. `force_signature` was found in no source that the author read.

In the review these were read for facts as well: the change log of apt, the manual of aptitude (GPL-2.0-or-later), opkg-key(1), more messages of commits of both variants of opkg and of OpenWrt, and two bug reports of Debian. Again some things were seen without looking for them in the results of web searches: the first line of a changed part of a patch to opkg, the name of a patch file of OpenWrt (`210-add-force-signature.patch`), a remark that `force_signature` is a long option, and a summary of a mail that quotes how apt compares yes and no. Nothing was opened or taken from them. The `force_signature` finding rests on the message of the OpenWrt commit of 2015 and the name.

The names of options, fields and files are quoted as facts. All files in tests and examples were written for this package.
