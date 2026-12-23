# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev-dependency | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz crate only (`fuzz/`) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

The library itself has no runtime dependencies.

## Fuzz-only transitive dependencies (expected set, unresolved until `cargo tree` is run)

Added by followup-02 on 2026-12-19. These crates are pulled only by the separate `fuzz/` crate
(through `libfuzzer-sys`). They are never linked into the library and never reach an embedded
target. Sources: the crates.io API. `/api/v1/crates/<name>/versions` gave the per-version
`license` and `rust_version`. `/api/v1/crates/<name>/<version>/dependencies` gave the edges and
features. This is the **expected** set from published manifests (latest `libfuzzer-sys` 0.4.x is
0.4.13), not a resolved lock file. It stays unresolved until
`cd fuzz && cargo tree -e normal,build` is run (NOT_RUN). LICENSE files were not inspected
(UNVERIFIED in the `standards/licensing.md` sense). All are permissive.

| Crate | Pulled by | Requirement (latest matching on crates.io) | SPDX (crates.io) | Declared `rust-version` | When |
|---|---|---|---|---|---|
| arbitrary | libfuzzer-sys (normal) | `^1` (1.5.0) | MIT OR Apache-2.0 | 1.71.0 | always, linked into the fuzz binary (`derive_arbitrary` stays off; libfuzzer-sys `arbitrary-derive` feature not enabled) |
| cc | libfuzzer-sys (build, feature `parallel`) | `^1.0.83` (1.15.0) | MIT OR Apache-2.0 | 1.65.0 | build script only |
| shlex | cc 1.15.0 | `^2.0.1` (2.0.1) | MIT OR Apache-2.0 | 1.46.0 | build only |
| find-msvc-tools | cc 1.15.0 | `^0.1.18` (0.1.18) | MIT OR Apache-2.0 | 1.65.0 | build only (non-optional dependency of cc) |
| jobserver | cc feature `parallel` | `^0.1.32` (0.1.36) | MIT OR Apache-2.0 | 1.85 (0.1.35+); 1.63 (0.1.34) | build only |
| libc | cc `parallel` (cfg unix), jobserver (cfg unix) | `^0.2.168` / `^0.2.171` (0.2.191) | MIT OR Apache-2.0 | 1.65 | build only, Unix hosts |
| getrandom | jobserver (cfg windows) | `^0.4` for 0.1.36 (0.4.4), `^0.3.2` for 0.1.34 (0.3.4) | MIT OR Apache-2.0 | 1.85 (0.4.x), 1.63 (0.3.4) | build only, Windows hosts |
| cfg-if | getrandom | `^1` (1.0.5) | MIT OR Apache-2.0 | 1.32 | build only, Windows hosts |
| once_cell | cc feature `parallel` in some older cc releases (checked: present in 1.0.99 and 1.1.0; absent in 1.0.90, 1.2.0, 1.15.0) | `^1` (1.21.4) | MIT OR Apache-2.0 | 1.65 | only if the lock file resolves an old `cc` |

The fuzz crate needs a nightly toolchain (`cargo fuzz`), so the `rust-version` values above (some
are 1.85) do not affect the library MSRV of 1.81. `libfuzzer-sys` also bundles libFuzzer C++
sources under NCSA (see the row above). That notice must be kept if fuzz binaries are
distributed.

Specifications consulted (cited, not copied):

- IETF Internet-Draft draft-ietf-opsawg-pcapng-06, "PCAP Now Generic (pcapng) Capture File Format", 19 September 2026, https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-06.txt — sections 3.1–3.6, 4.1–4.8, 10.1 paraphrased. Internet-Drafts are subject to the IETF Trust Legal Provisions; no text was reproduced.

Crates evaluated but not used (no code copied): pcap-parser 0.17.0 (MIT/Apache-2.0), pcap-file 3.0.0 (MIT), pcapng 1.0.0 (MIT), pcapng-writer 0.1.0 (MIT), pcarp 2.0.0, pcapng-lib 0.1.1 (MIT).

Synthetic fixture values: IPv4 192.0.2.1 (RFC 5737 documentation range), locally administered MAC 02:00:00:00:00:01/02, Private Enterprise Number 32473 (RFC 5612 documentation PEN), EtherType 0x88B5 (IEEE local experimental).
