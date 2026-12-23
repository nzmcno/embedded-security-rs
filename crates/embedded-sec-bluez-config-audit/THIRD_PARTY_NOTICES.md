# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded in `tasks/AGENT_BRIEF.md` (no NCSA text file in the archive); not checked again for this package |

No runtime dependencies.

Read for facts, not copied:

- BlueZ (GPL-2.0-or-later, parts LGPL-2.1-or-later): published configuration files, documentation, `ChangeLog`, commit messages.
- BlueZ source: parts of `src/main.c`, `profiles/input/manager.c`, `profiles/input/device.c`, `profiles/input/hog.c`, `profiles/network/manager.c`, `plugins/policy.c`. Tags and reasons are in `../../specifications/bluez-config-audit.md`.
- GLib (LGPL-2.1-or-later): public documentation of the key file format. Finer rules come from the specification and review of `embedded-sec-rauc-config-audit`.

Because of the source that was read, the reviewer compared this package with it: licence review DONE on 2026-12-23 by reviewer-81, a technical reading, not legal advice. The lists of names in `src/key.rs` followed the order of the source and were put into alphabetical order. Nothing else looked copied or translated. For the review, `src/adapter.c`, `src/agent.c`, `profiles/audio/csip.c` and `src/shared/csip.c` of BlueZ, `gkeyfile.c` of GLib, and `smp.c`, `hci_core.c` and `hci_event.c` of Linux (GPL-2.0) were read as well.

Names of sections, keys and values, defaults and release numbers are quoted as facts.
