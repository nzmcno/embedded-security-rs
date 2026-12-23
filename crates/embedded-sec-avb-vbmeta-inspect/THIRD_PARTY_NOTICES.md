# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| `sha2` | optional (feature `sha2`) and dev | `0.10.9`, `default-features = false` | MIT OR Apache-2.0 | https://github.com/RustCrypto/hashes | 2026-12-23, in this repository for `embedded-sec-suit-manifest-inspect` (same version and features) |
| `proptest` | dev only | `1`, `default-features = false`, `std` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | the same review |
| `libfuzzer-sys` | fuzz harness only | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | the same review; its archive has no NCSA text file |

The default build has no dependencies. `sha2` pulls further RustCrypto crates and `generic-array`, which is
MIT only.

## Expected transitive set of `sha2` 0.10.9 without default features

Taken from the review for `embedded-sec-suit-manifest-inspect`, not resolved again. Run
`cargo tree -e normal,build --features sha2` during validation (NOT_RUN) and look again if another version or
crate appears.

| Crate | Version | SPDX | When pulled |
|---|---|---|---|
| `digest` | 0.10.7 | MIT OR Apache-2.0 | always |
| `block-buffer` | 0.10.4 | MIT OR Apache-2.0 | always |
| `crypto-common` | 0.1.7 | MIT OR Apache-2.0 | always |
| `generic-array` | 0.14.7 | MIT | always |
| `typenum` | 1.20.1 | MIT OR Apache-2.0 | always |
| `cfg-if` | 1.0.5 | MIT OR Apache-2.0 | always |
| `version_check` | 0.9.5 | MIT/Apache-2.0 | build script of `generic-array`, not linked |
| `cpufeatures` | 0.2.17 | MIT OR Apache-2.0 | x86, x86_64 and aarch64 only |
| `libc` | 0.2.191 | MIT OR Apache-2.0 | some aarch64 and loongarch64 hosts |

A binary with the feature `sha2` must carry the MIT notice of `generic-array` (Copyright (c) 2015 Bartłomiej
Kamiński) and the notices of the others under the licence that is chosen.

## Sources read, nothing copied

- Android Open Source Project, `external/avb`, commits `d0168f0691745c7e74c1c2ac6d644feb2f23a63c` and
  `761178607206f4cb2af79ed9eec52d8cbd814adb`: README.md, headers and sources of libavb, `avbtool.py`, two unit
  tests. The opened code files carry the MIT licence text (The Android Open Source Project); `avb_rsa.c` also has a BSD
  style part (The Chromium OS Authors). README.md and the `.pem` files have no licence header.
- `src/key.rs` holds SHA-256 digests of five public test keys. They were computed from the `.pem` files in
  `test/data`; the keys themselves are not in this package. One digest appears in a unit test of AVB (MIT) and
  one in the U-Boot documentation. Digests are facts.
- U-Boot documentation on AVB, dm-verity and dm-init documentation of the Linux kernel. No source code of U-Boot or
  Linux was opened.

- Read in the independent review: AOSP `system/core` (`init/selinux.cpp`, `fs_mgr/libfs_avb/avb_util.cpp`, Apache-2.0),
  the kernel parameters documentation, and Android's pages on the boot flow and SELinux.
- Read by agent-74 on 2026-12-23, documentation only: the kernel parameters and dm-verity pages of Linux v7.0 (GPL-2.0),
  Android's page on system-as-root, and `shell_and_utilities/README.md` of AOSP `system/core` (main).
- Read by reviewer-77 on 2026-12-23: the kernel parameters and dm-verity pages of Linux v7.4 (GPL-2.0). For the related
  packages, reviewer-77 also read some C files of Linux; nothing of them is used here.

## Crates read only to assess the gap (no code used)

`android-doctor` 0.5.1 (MIT), `verity-hash` 0.1.0 (MIT), `samloader` 3.0.0 (Apache-2.0), and only the README of
`spdpac` 0.2.0 (AGPL-3.0-only). Details: `../../specifications/avb-vbmeta-inspect.md`.
