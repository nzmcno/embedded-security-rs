# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies.

Specifications consulted (cited, not copied):

- Matter Specification R1.0, Connectivity Standards Alliance Document 22-27349, 2022-09-28: §2.5.2, §2.5.3, §5.1.1 to §5.1.7. Public mirror: https://cdn.sparkfun.com/assets/home_page_posts/6/2/4/6/Matter-1.0-Core-Specification.pdf (retrieved 2026-12-23).

Source code read as a cross-check, not copied:

- project-chip/connectedhomeip, tag `v1.6.1.0`, commit 3bcdd56ba54fb88b2afb4bfef575014671df7aa7, Apache-2.0, https://github.com/project-chip/connectedhomeip. Files and lines are listed in `../../specifications/matter-onboarding-audit.md`. Short test values (example codes and their field values) are quoted in tests with file and line.
