# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev-dependency | `1` | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz harness only (`fuzz/`) | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies. No code was copied from any dependency, crate or tool.

Publications consulted for facts (names, code points, status), not copied:

- RFC 4250, 4251, 4253, 4344, 4419, 4432, 4462, 5647, 5656, 6151, 6187, 6194, 6668, 8268, 8308, 8332, 8709, 8731,
  8732, 8758, 9142, 9941, 10042.
- IANA, "Secure Shell (SSH) Protocol Parameters", last updated 2026-09-08.
- Internet-Drafts: draft-ietf-sshm-strict-kex-03, draft-miller-sshm-aes-gcm-01,
  draft-ietf-sshm-chacha20-poly1305-04, draft-miller-ssh-cert-06. Cited through the IANA registry only:
  draft-harrison-mlkem-ssh-01, draft-sfluhrer-ssh-mldsa-08, draft-ietf-sshm-composite-sigs-00.
- NVD entry of CVE-2023-48795 and https://terrapin-attack.com.

Software read for names and behaviour, not copied:

- OpenSSH (BSD-style licences), commit `81a6355b175fc90f51e164728a111d925d8575c8`: `PROTOCOL`, `PROTOCOL.u2f`,
  `myproposal.h`, `kex.c`, `kex-names.c`, `mac.c`, `cipher.c`, key type tables; `mac.c` and `cipher.c` of V_7_5_P1;
  the release notes at https://www.openssh.org/releasenotes.html.
- Dropbear (MIT-style licence): `CHANGES`, `algo.h`, `common-algo.c`.
- Read by the independent review for names and behaviour: OpenSSH `match.c` at the same commit, `sshkey.c` and
  `myproposal.h` of V_6_9_P1; Dropbear `ssh.h`, `sysoptions.h`, `common-kex.c`, `signkey.c`; libssh2 and Go
  `x/crypto/ssh` (BSD-style licences).
- Published sources of the crates compared in the specification.

The database and code of `ssh-audit` were not opened. GPL and LGPL crates were judged by metadata only.
