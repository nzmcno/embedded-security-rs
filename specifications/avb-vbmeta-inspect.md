# Specification: embedded-sec-avb-vbmeta-inspect

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE (description and findings for AVB metadata; no signature verification) |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED (self-review) |
| Validation | NOT_RUN |
| Owner | agent-63 |
| Date | 2026-12-23 |

## Problem

A developer wants to check the Android Verified Boot (AVB 2.0) metadata of their own
device image before release. Typical mistakes are a published test key, verification
switched off by a flag, a partition that no descriptor covers, or a kernel command line
that weakens dm-verity. The input is a byte slice, the output a typed description and
findings with a stable code, a severity and an offset. AVB is also used outside Android,
for example by U-Boot.

## Non-goals

- **No signature verification.** A signature is seen, not verified. The feature `sha2`
  compares hashes, which anyone who changes an image can compute again.
- No creation, signing, patching or resigning of images.
- No statement about the lock state of a device, its stored rollback indexes or the key
  in its bootloader. None of them is in the image.
- No reading of partition contents. The hash of a partition can be compared with a digest
  that the caller computed.
- No decoding of the public key metadata (used by `libavb_cert`), of the FEC fields and of
  property values.
- No following of chain descriptors. Each chained partition is a separate input.

## Evidence of gap

Checked 2026-12-23 through the crates.io API and the published archives. Search words: avb,
vbmeta, avbroot, "android verified boot", android-doctor, verity-hash, spdpac, samloader, libavb,
dm-verity. A negative search result is not proof of absence.

| Crate | Version | What it does | no_std | Why it does not cover this | License |
|---|---|---|---|---|---|
| [`android-doctor`](https://crates.io/crates/android-doctor) | 0.5.1 (2026-10-10) | **Closest match.** Host program; reads header, footer and descriptors, verifies the RSA signature and partition hashes, reports flags, unsigned images and coverage | no | A binary without a library, edition 2024, many `std` dependencies; its AVB module cannot be called from other code | MIT |
| [`verity-hash`](https://crates.io/crates/verity-hash) | 0.1.0 (2024-12-08) | Computes and verifies a dm-verity hash image | no hint found | Does not read vbmeta | MIT |
| [`samloader`](https://crates.io/crates/samloader) | 3.0.0 (2026-12-16) | Downloads and flashes Samsung firmware, can set the disable flags of a vbmeta image | no | No inspection | Apache-2.0 |
| [`spdpac`](https://crates.io/crates/spdpac) | 0.2.0 (2026-12-06) | Unpacks Spreadtrum archives | no | Knows only the partition names; only its README was read because of the licence | AGPL-3.0-only |

`avbroot` and `libavb` are not on crates.io. The other hits for "avb" are about Audio Video
Bridging. Outside crates.io: `avbroot` (GitHub, a host program that patches and signs; only its
`Cargo.toml` was read), Rust bindings of the C library in the AOSP repository (directory `rust`,
not opened), and a few GitHub projects that switch verification off or show metadata in a
browser (only their descriptions were read).

**Decision: CREATE.** Anyone who wants signature and partition hashes verified on a host should
use `avbtool verify_image` or `android-doctor`. This crate is for the judgement as a library:
callable in a build system or in a small tool on a device, and with findings those programs do
not give, for example on command lines, shared rollback locations and understated versions.

## Sources

| Source | State | Used for |
|---|---|---|
| AOSP `external/avb`, branch android17-qpr2-release, commit `d0168f0691745c7e74c1c2ac6d644feb2f23a63c` (2026-08-20, AVB 1.4) | opened: README.md, the libavb headers and sources for vbmeta, descriptors, footer, keys and slot verification, `avbtool.py`, two unit tests, the `.pem` test keys | format, behaviour of libavb and avbtool, test keys |
| the same, main, commit `761178607206f4cb2af79ed9eec52d8cbd814adb` (2025-03-13, AVB 1.3) | the same files | what is new in 1.4 |
| [U-Boot AVB documentation](https://docs.u-boot.org/en/latest/android/avb2.html) | read 2026-12-23 | defaults outside Android |
| [dm-verity documentation](https://docs.kernel.org/admin-guide/device-mapper/verity.html) and dm-init | read 2026-12-23 | hashtree fields, table options |
| [Kernel parameters](https://www.kernel.org/doc/Documentation/admin-guide/kernel-parameters.txt) | read 2026-12-23 (review): `enforcing`, `selinux`, `init`, `rdinit` | command line rules |
| AOSP `system/core`, main: `init/selinux.cpp`, `fs_mgr/libfs_avb/avb_util.cpp` (Apache-2.0) | read 2026-12-23 (review) | what Android does with `androidboot.selinux` and `androidboot.veritymode` |
| Android documentation: [boot flow](https://source.android.com/docs/security/features/verifiedboot/boot-flow), [SELinux](https://source.android.com/docs/security/features/selinux/validate) | read 2026-12-23 (review) | the same parameters |
| Android documentation: [system-as-root](https://source.android.com/docs/core/architecture/partitions/system-as-root); AOSP `system/core`, main: [`shell_and_utilities/README.md`](https://android.googlesource.com/platform/system/core/+/refs/heads/main/shell_and_utilities/README.md) | read 2026-12-23 | `init=/init`; which programs are a shell |

The opened C and Python files carry the MIT licence text; `avb_rsa.c` also has a BSD style part.
README.md and the `.pem` files have no licence header; the LICENSE file of the repository names
MIT, Apache-2.0 and BSD and refers to each file. Nothing was copied. The source code of U-Boot is
GPL-2.0 and was not opened. File names below refer to the first commit.

## Format

All numbers are big-endian. A vbmeta structure has three blocks: header (256 bytes),
authentication block, auxiliary block.

| Offset | Size | Header field | Relative to |
|---|---|---|---|
| 0 | 4 | magic `AVB0` | |
| 4, 8 | 4, 4 | required libavb version, major and minor | |
| 12, 20 | 8, 8 | size of authentication and auxiliary block, multiples of 64 | |
| 28 | 4 | algorithm | |
| 32, 40 | 8, 8 | hash offset, size | authentication block |
| 48, 56 | 8, 8 | signature offset, size | authentication block |
| 64, 72 | 8, 8 | public key offset, size | auxiliary block |
| 80, 88 | 8, 8 | public key metadata offset, size | auxiliary block |
| 96, 104 | 8, 8 | descriptors offset, size | auxiliary block |
| 112 | 8 | rollback index | |
| 120 | 4 | flags: 1 hashtree disabled, 2 verification disabled | |
| 124 | 4 | rollback index location | |
| 128 | 48 | release string, last byte NUL | |
| 176 | 80 | reserved, zero | |

**The signature covers header and auxiliary block, not the authentication block.**

The footer is the last 64 bytes of a partition: magic `AVBf`, version major and minor (4, 8),
original image size (12), vbmeta offset (20), vbmeta size (28), 28 reserved bytes (36).

A descriptor has a tag (8 bytes), the number of following bytes (8 bytes, multiple of 8) and
contents:

| Tag | Kind | Fixed part | Variable part |
|---|---|---|---|
| 0 | property | 32 | key, NUL, value, NUL |
| 1 | hashtree | 180 | partition name, salt, root digest |
| 2 | hash | 132 | partition name, salt, digest |
| 3 | kernel command line | 24 | text |
| 4 | chain partition | 92 | partition name, public key |

| Algorithm | Value | Hash | Signature | Public key |
|---|---|---|---|---|
| NONE | 0 | 0 | 0 | 0 |
| SHA256_RSA2048, 4096, 8192 | 1, 2, 3 | 32 | 256, 512, 1024 | 520, 1032, 2056 |
| SHA512_RSA2048, 4096, 8192 | 4, 5, 6 | 64 | 256, 512, 1024 | 520, 1032, 2056 |
| MLDSA65, MLDSA87 (AVB 1.4) | 7, 8 | 0 | 3309, 4627 | 1956, 2596 |

## Public API

```rust,ignore
pub fn parse_vbmeta(input: &[u8]) -> Result<VbmetaImage<'_>, Error>;
pub fn parse_partition(input: &[u8]) -> Result<VbmetaImage<'_>, Error>;
pub fn parse_footer(tail: &[u8], partition_len: u64) -> Result<Footer, Error>;
pub fn assess(image: &VbmetaImage<'_>, policy: &Policy<'_>) -> Report;
pub fn coverage(image: &VbmetaImage<'_>, partition: &str) -> Coverage;
pub fn compare_digest(image: &VbmetaImage<'_>, partition: &str, digest: &[u8]) -> DigestComparison;
pub fn published_test_key(sha256: &[u8; 32]) -> Option<TestKey>;
```

`Policy::new` needs an `ImageRole`, because the same bytes mean different things:

| Role | Meaning |
|---|---|
| `TopLevel` | the main vbmeta, normally the partition `vbmeta` |
| `Chained` | a structure that a chain descriptor names, or one that is loaded without a vbmeta partition (recovery) |
| `Embedded` | a structure behind a footer that no chain descriptor names. libavb does not read it; only a copy of its descriptors in a signed vbmeta counts |

## What is an error and what is a finding

An **error** says that nothing was judged: input too short, no vbmeta, an erased area, an
unsupported footer or major version, sizes that overflow, a field outside its block. A missing
vbmeta is therefore never a clean result. Everything that can still be described is a **finding**.

Differences from libavb, on purpose:

- After a footer that is damaged or states more than 64 KiB, libavb looks at offset 0 of the
  partition. Here a footer with the right magic and wrong contents is an error.
- libavb checks the descriptors only against the loaded data. Here descriptors outside the
  auxiliary block are an error, because the signature does not cover them.
- libavb silently ends the list at a descriptor with a wrong length. Here that is
  `AVB-DESCRIPTORS-DAMAGED`.

## Findings

There are 82 codes. **High**: verification is absent or can be bypassed, libavb rejects the image,
or the report is incomplete. **Medium**: weaker than it looks, or it depends on the device.
**Low**: a deviation. **Info**: something the reader must know. Severities are this crate's own
judgement. Source names: S = `avb_slot_verify.c`, V = `avb_vbmeta_image.c`, T = `avbtool.py`,
D = `avb_descriptor.c`, R = README.md, K = kernel documentation on dm-verity, N = kernel parameters,
A = `init/selinux.cpp`, F = `avb_util.cpp` of `fs_mgr/libfs_avb`, P = policy of this crate or the caller.

| Code (`AVB-` left out) | Severity | Condition | Basis |
|---|---|---|---|
| `ALGORITHM-NONE` | High | not signed; roles TopLevel and Chained | V, S |
| `ALGORITHM-UNKNOWN` | High | value above 8 | V |
| `HASH-LENGTH`, `SIGNATURE-LENGTH` | High | length does not fit the algorithm | V |
| `HASH-MISMATCH` | High | stored hash is not the hash of header and auxiliary block (`sha2`) | V |
| `SIGNATURE-BLANK` | High | only 0x00 or only 0xFF | P |
| `KEY-MISSING`, `KEY-SIZE` | High | no key, or a size that does not fit; vbmeta and chain descriptors | V, S |
| `KEY-MALFORMED` | High | stated length wrong; RSA modulus even or too short, or `n0inv` not -1/n; ML-DSA key blank | `avb_crypto.h` |
| `KEY-UNEXPECTED` | High | differs from the caller's key | P |
| `TEST-KEY` | High | a published AVB test key (`sha2`) | test/data |
| `BLOCK-ALIGNMENT` | High | block size not a multiple of 64 | V |
| `RELEASE-STRING` | High | last byte is not NUL | V |
| `TOO-LARGE` | High | structure above 64 KiB | S |
| `FLAG-HASHTREE-DISABLED`, `FLAG-VERIFICATION-DISABLED` | High | bit 0, bit 1; TopLevel | R, S |
| `FLAGS-IN-CHAINED` | High | any flag; Chained | S |
| `ROLLBACK-BELOW-MINIMUM` | High | index below the caller's minimum | S |
| `ROLLBACK-LOCATION-RANGE` | High | location above 31, or 0 in a chain descriptor | S |
| `ROLLBACK-LOCATION-SHARED` | High | a chain descriptor uses the location of another one or of the top level | T |
| `NOTHING-COVERED` | High | no readable hash, hashtree or chain descriptor | P |
| `PARTITION-NOT-COVERED` | High | no readable descriptor names an expected partition | S, P |
| `PARTITION-WRONG-KIND` | High | covered, but not for the stage the caller stated | S, P |
| `NAME-INVALID` | High | empty, above 31 bytes, not UTF-8, or with control characters | S, P |
| `DESCRIPTORS-DAMAGED` | High | a length in the list is wrong; the rest was not read | D |
| `DESCRIPTOR-MALFORMED` | High | contents do not fit; not for properties | S |
| `DESCRIPTORS-LIMIT` | High | more than 256 descriptors; the rest was not judged | P |
| `HASH-ALGORITHM` | High | hash descriptor with anything but sha256 or sha512 | S |
| `HASHTREE-ALGORITHM` | High | algorithm not known here; or a persistent digest with other than sha1, sha256, sha512 | S, P |
| `HASHTREE-GEOMETRY` | High | version above 1, block size not a power of two from 512, sizes not whole blocks, tree inside the data | K |
| `DIGEST-LENGTH` | High | length does not fit the algorithm | S |
| `DIGEST-BLANK` | High | only 0x00 or only 0xFF | P |
| `COVERS-NOTHING` | High | image size 0 | P |
| `CHAIN-NOT-TOP-LEVEL` | High | chain descriptor in a chained structure | S |
| `CMDLINE-VERITY-WEAK` | High | `androidboot.veritymode` is logging, disabled or ignore_corruption; option `ignore_corruption` in any case, with hyphen or underscore | S, K, F |
| `CMDLINE-SELINUX-OFF` | High | `androidboot.selinux=permissive`; `enforcing` or `selinux` with value 0 | A, N |
| `CMDLINE-SHELL` | High | `init=` or `rdinit=` names a shell | N, P |
| `CMDLINE-ENCODING` | High | not UTF-8 | S |
| `ALGORITHM-MLDSA` | Medium | needs libavb 1.4 with a backend that has ML-DSA | V |
| `VERSION-NEWER` | Medium | requires a libavb above 1.4 | V |
| `VERSION-UNDERSTATED` | Medium | uses a feature newer than the version it requires | T |
| `FLAGS-UNKNOWN` | Medium | unknown bits in the header or in a descriptor | headers |
| `ROLLBACK-ZERO` | Medium | index 0; roles TopLevel and Chained | R |
| `ROLLBACK-VERY-HIGH` | Medium | index above 4294967295 | P |
| `PARTITION-TWICE` | Medium | several hash, hashtree or chain descriptors with the same name | T |
| `NAME-SLOT-SUFFIX` | Medium | ends with `_a` or `_b` without do-not-use-ab | R |
| `DESCRIPTOR-UNKNOWN` | Medium | tag above 4; libavb ignores it | S |
| `PROPERTY-MALFORMED` | Medium | contents do not fit; libavb skips it | `avb_property_descriptor.c` |
| `HASHTREE-SHA1` | Medium | sha1, the default of avbtool | T |
| `HASHTREE-CHECK-ONCE`, `CMDLINE-CHECK-ONCE` | Medium | check_at_most_once, on the command line in any case, with hyphen or underscore | K |
| `PERSISTENT-DIGEST` | Medium | digest length 0: the digest is stored on the device | R, S |
| `PERSISTENT-WITH-AB` | Medium | persistent digest without do-not-use-ab | S |
| `FOOTER-GEOMETRY` | Medium | the original image reaches into the vbmeta | T |
| `CMDLINE-VALUE-UNCLEAR` | Medium | a judged parameter with an unknown value; for `enforcing` and `selinux` anything but the numbers 0 and 1 | A, N, P |
| `CMDLINE-STATE-CLAIM` | Medium | presets `androidboot.verifiedbootstate`, `androidboot.flash.locked` or `androidboot.vbmeta.*` | R, P |
| `CMDLINE-NUL` | Medium | NUL in the text; libavb loses the rest | S |
| `CMDLINE-QUOTE-OPEN` | Medium | odd number of double quotes in a text between NULs; the place is the one of the last quote | N, P |
| `FLAGS-IGNORED` | Low | flags in an embedded structure | S |
| `ROLLBACK-LOCATION-IGNORED` | Low | location other than 0 in a chained structure | S |
| `RESERVED-NONZERO` | Low | reserved or padding bytes in header, footer or descriptor | headers |
| `UNUSED-BYTES` | Low | bytes other than 0 in a block that no field refers to | T |
| `TRAILING-BYTES` | Low | bytes behind the structure that are neither 0x00 nor 0xFF | P |
| `PROPERTY-TERMINATOR` | Low | key or value without NUL behind it; libavb checks only the key, and skips the property then | `avb_property_descriptor.c` |
| `SALT-MISSING` | Low | no salt or only zeros; not for persistent digests | T |
| `HASHTREE-VERSION` | Low | dm-verity version 0 | K |
| `HASHTREE-NOT-STORED` | Low | tree size 0 and more than one data block; a single block needs no tree | T |
| `CMDLINE-VERITY-FIXED` | Low | `androidboot.veritymode` with a strict value; the bootloader should set it | S |
| `CMDLINE-INACTIVE` | Low | a High or Medium command line finding in a descriptor that does not apply with the flags of this top level | S |
| `CMDLINE-INIT-REPLACED` | Low | `init=` or `rdinit=` with a program that is neither a shell nor `/init` | N, P |
| `SIGNATURE-NOT-VERIFIED` | Info | always, if there is a signature | P |
| `HASH-NOT-CHECKED` | Info | without `sha2` | P |
| `TEST-KEY-NOT-CHECKED` | Info | without `sha2`, or a key type without a digest in the table | P |
| `KEY-NOT-COMPARED`, `ROLLBACK-NOT-COMPARED`, `PARTITIONS-NOT-COMPARED` | Info | the caller did not state what to expect | P |
| `EMBEDDED-NOT-READ` | Info | role Embedded; signature, key and rollback index not judged | S |
| `CHAIN-NOT-FOLLOWED` | Info | chain descriptor; judge that partition separately | P |
| `DO-NOT-USE-AB` | Info | flag of a descriptor | headers |
| `FOOTER-MISSING` | Info | `parse_partition` found no footer and read offset 0 | S |
| `CMDLINE-INIT` | Info | `init=/init` or `rdinit=/init` | Android documentation, P |
| `CMDLINE-OTHER` | Info | words that were not judged, with their number | P |

Notes on the command line, from the independent review:

- Kernel parameters: `enforcing` and `selinux` take 0 or 1; the default is 0 (permissive) for `enforcing` and 1
  for `selinux`. Other numbers have no documented meaning. That dm-verity ignores the case of its options is
  general knowledge; the source code of Linux (GPL-2.0) was not opened.
- Android's `init` treats every value of `androidboot.selinux` but `permissive` as enforcing, honours `permissive`
  only in builds that allow it, and sets the mode itself after `enforcing=`. `CMDLINE-VALUE-UNCLEAR` for another
  value is a hint at a mistake there, not at a weakness.
- For `androidboot.veritymode`, AOSP knows `enforcing`, `eio`, `logging` and `panicking`. With any other value it
  does not set up the verity device. `disabled` comes from libavb. The Android page on the boot flow also names
  `restart`, which that code does not know, so it gives `CMDLINE-VALUE-UNCLEAR`.
- Shells are `sh`, `ash`, `bash`, `busybox`, `dash`, `hush`, `ksh`, `mksh`, `sulogin`, `toybox` and `zsh`, by the last part of
  the path. Android documents mksh as its shell and `toolbox` as a set of single tools, so `toolbox` is not one.
- Android documents `init=/init` in the command line of devices with system-as-root, so it is Info.
- The kernel documentation says that double quotes protect spaces in values. That a quote without an end reaches to
  the end of the command line is general knowledge.
- AVB's README.md lists `check_at_most_once` under version 1.2, avbtool requires 1.1 for it.
  `VERSION-UNDERSTATED` follows avbtool.

## Published test keys

The table holds SHA-256 digests of public keys in the AVB format. Computed on 2026-12-23 from the
`.pem` files in `test/data` of the first commit with `openssl`, `bc`, `xxd` and `shasum`:

| Key | SHA-256 of the AVB format | Cross-check |
|---|---|---|
| `testkey_rsa2048` | `22de3994532196f61c039e90260d78a93a4c57362c7e789be928036e80b77c8c` | equals the value in `avb_slot_verify_unittest.cc`; SHA-1 equals `avbtool_unittest.cc` |
| `testkey_rsa2048_2` | `2bed47451bc698e9e82d92a6668bd03ab6cf8dd1a144341cb7f426f20b2879cf` | SHA-1 equals `avbtool_unittest.cc` |
| `testkey_rsa4096` | `7728e30f50bfa5cea165f473175a08803f6a8346642b5aa10913e9d9e6defef6` | SHA-1 equals `avbtool_unittest.cc`; the U-Boot documentation shows the same SHA-256 |
| `testkey_rsa8192` | `e15e2365469ce672a91d02cc8d9c2f29b787481e574d3b56ac774153d7ced614` | same method, no published digest found |
| `testkey_cert_psk` | `7ec02ee1be696366f3fa91240a8ec68125c4145d698f597aa2b3464b59ca7fc3` | same method, no published digest found |

The ML-DSA test keys are left out: the local `openssl` 3.0.7 could not read them. Such keys give
`AVB-TEST-KEY-NOT-CHECKED`. Other known keys (vendors, U-Boot boards) are not in the table.

## Text from the image

Partition names, property keys and values, command lines, the release string, algorithm names,
salts, digests and keys never appear in `Debug`, in errors or in findings: only numbers, offsets and
lengths. `PartitionName` has a `Display` for an explicit print. It shows 1 to 31 characters of
`A-Z a-z 0-9 _ - .` and otherwise only the length. Accessors return the bytes themselves.

## Limits

| Limit | Value | Over the limit |
|---|---|---|
| judged descriptors | 256 | `AVB-DESCRIPTORS-LIMIT`; `coverage` and `compare_digest` answer `Unknown` unless they found something |
| size of the structure | none; above 64 KiB `AVB-TOO-LARGE` | |

## Invariants

- No panic, no `unsafe`, no heap, no recursion. Offsets and sizes are added with checks.
- Every finding has one place in a fixed table, so none is lost.
- Work: linear in the input, plus at most 256 x 256 comparisons of names of at most 31 bytes, plus
  256 comparisons per expected partition.

## Threat model

Hostile input: truncated data, huge sizes, fields that point into other blocks, descriptors that hide
later ones, names that differ from the expected one, text that imitates harmless parameters. Not
covered: a forged signature, and an image that is consistent and signed but not the intended one.

## Tests (authored, not run)

Synthetic structures from a builder in the tests, with an invented key in the right format. Every
finding in a test, except `AVB-TEST-KEY`: that needs a real test key, which is not stored here; only
the table lookup is tested. Truncation at every length, limits and one above, redaction with a marker in
every text field, property tests for "never panics", one fuzz target.
