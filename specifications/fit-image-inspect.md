# Specification: embedded-sec-fit-image-inspect

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED (self-review) |
| Validation | NOT_RUN |
| Owner | agent-51 |

## Problem

Embedded Linux devices and gateways often boot a U-Boot FIT image (Flattened Image Tree): a device tree
that holds kernel, device trees, ramdisk and firmware, plus configurations that say which of them belong
together. Verified boot depends on details that are easy to get wrong and invisible in a working boot:
whether the configurations are signed or only the images, which images a signature lists, and whether the
public key in U-Boot's own (control) device tree is marked as required. An unsigned FIT boots just as well.

The owner needs an offline answer before a release, or for a flash dump they are entitled to read: what is
in the image, what is signed, what is not, and would U-Boot insist on it.

## Non-goals

- **No signature verification and no hash calculation.** "Signature present" means that a node with a
  value exists. It does not mean that the signature is valid. Use `fit_check_sign` from U-Boot for that.
- No extraction, decompression or decryption of images, no creation or change of FIT images.
- No parsing of the `compatible` match, overlays or the memory reservation block.
- No legacy uImage format, no U-Boot pre-load header (`image-pre-load`).
- No check of the U-Boot build (`CONFIG_FIT_SIGNATURE` and similar). The bytes do not contain it.

## Evidence of gap

Checked 2026-12-23 through the crates.io API (queries `fit image u-boot`, `flattened image tree`,
`u-boot fit`, `uimage`, `itb u-boot`, `device tree no_std`). Negative results are not proof of absence.

### FIT inspection

| Crate | License | Finding |
|---|---|---|
| `fitimage` 0.1.7 (2026-09-28), https://crates.io/crates/fitimage | MIT OR Apache-2.0 | Creates FIT images. No inspection (judged by its published description). |
| `ostool` 0.33.1, https://crates.io/crates/ostool | MIT OR Apache-2.0 | Development tool for operating systems (description only). |
| `vmlinuxkit` 0.2.2, https://crates.io/crates/vmlinuxkit | Apache-2.0, Rust 1.85 | Reads Linux kernel images (description only). |

No crate was found that reports on the signatures of a FIT.

### Device tree parsers

| Crate | License | MSRV | Assessment |
|---|---|---|---|
| `dtoolkit` 0.6.0 (2026-12-17), https://crates.io/crates/dtoolkit | Apache-2.0 OR MIT | 1.88 | Best candidate: `no_std`, no panics by design, depth limit (default 64), an event iterator that would show duplicates. MSRV above 1.81. Rejects the whole tree on the first defect. |
| `device_tree_blob` 0.2.0 (2026-12-17), https://crates.io/crates/device_tree_blob | MIT OR Apache-2.0 | 1.88 | MSRV above 1.81. Source not read. |
| `fdt-raw` 0.3.0, https://crates.io/crates/fdt-raw | MIT OR Apache-2.0 | none declared, edition 2024 (needs 1.85) | Ends the iteration at a defect and only logs it: the caller sees a short tree without an error. Path stack of 16, pushes beyond it are dropped silently. |
| `fdt-rs` 0.4.5 (2024), https://crates.io/crates/fdt-rs | MIT | none | `unsafe` constructor and token reader, alignment requirement, eight dependencies (one is `unsafe_unwrap`). |
| `dtb-walker` 0.2.0-alpha.3 (2022), https://crates.io/crates/dtb-walker | MIT | none | Recursive without a depth limit; panics on malformed input (`unwrap`, `unreachable!`, slicing). |
| `hermit-dtb` 0.1.1, https://crates.io/crates/hermit-dtb | MIT OR Apache-2.0 | none | `unsafe` constructor from a raw pointer, `unwrap` on input. |
| `deforest` 0.3.2, https://crates.io/crates/deforest | MIT | 1.74 (published), 1.82 in the repository | Three dependencies. Behaviour on malformed input not assessed. |
| `flat_device_tree` 3.1.1, `fdt` 0.2.0-alpha3, `fdt-parser` 0.4.19 | MPL-2.0 | none | Not allowed by `standards/licensing.md` without review. |

**Decision: CREATE, with a bounded walker of our own.** Reasons: the one suitable crate needs Rust 1.88. More
important, the findings depend on what U-Boot's libfdt would see, not on what a clean parser would return:
the first of two equal nodes wins, `kernel` also matches `kernel@1`, properties after a subnode are
invisible, only the first of two equal properties counts. A walker that shows the raw order and applies
exactly these rules is about 600 lines with its documentation. It has no dependencies.

## Facts and where they come from

Device tree format: Devicetree Specification, chapter 5 (Apache-2.0),
https://github.com/devicetree-org/devicetree-specification . FIT format: Flat Image Tree Specification,
main branch at `768a54b3a882` (2026-11-29), https://github.com/open-source-firmware/flat-image-tree .
Consumer behaviour: libfdt (`fdt.c`, `fdt_ro.c`, `fdt_check.c`; GPL-2.0-or-later OR BSD-2-Clause, read under
BSD-2-Clause) and the U-Boot sources and documentation (GPL-2.0+, facts only, no text or code taken).

| Fact | Source |
|---|---|
| Header of ten big-endian words, tokens 1, 2, 3, 4, 9; properties come before subnodes | Devicetree Specification 5.2, 5.4 |
| `/images`, `/configurations`, `default`, node and property names, algorithm names and value sizes | FIT specification, chapter "FIT Format" |
| Everything in a configuration except `description`, `compatible`, `cmdline`, `load-only` is an image reference | FIT specification, "Image references" |
| A configuration signature covers root, configuration, each referenced image and its hash, cipher, dm-verity and OS-request nodes; `data`, `data-size`, `data-position`, `data-offset` are left out | FIT specification, "Hash contents" |
| `hashed-nodes` is not protected and only a hint; `sign-images` is deprecated | FIT specification, "Image-signature nodes" |
| `hashed-strings` normally starts at 0 | same |
| Signed images alone allow mix and match | FIT specification, chapter "Security"; U-Boot `doc/usage/fit/signature.rst` |
| A name without `@` also matches a node with a unit address; first match wins | libfdt `fdt_ro.c` |
| Only the first property of a name is found, and none after a subnode | libfdt `fdt_ro.c` |
| Nodes with `@` allowed signature bypass (CVE-2021-27138); U-Boot refuses them since 2021.04-rc2 if `CONFIG_FIT_FULL_CHECK` and `CONFIG_FIT_SIGNATURE` are set | NVD; U-Boot commits `3f04db891a35`, `79af75f7776f`; `boot/image-fit.c` |
| U-Boot up to 2026.01 takes the signed nodes from `hashed-nodes` (CVE-2026-46728); from 2026.04 it builds the list itself | NVD; U-Boot commit `2092322b31cc`; `boot/image-fit-sig.c` at the tags v2025.10 to v2027.01-rc5 |
| `mkimage` up to 2026.10 signs only `kernel`, `fdt` and `script` unless `sign-images` says otherwise; 2027.01-rc1 signs every reference | `tools/image-host.c` at the same tags |
| The dm-verity node is part of the signed list from 2026.10 | `boot/image-fit-sig.c` |
| A hash node with a non-zero 4-byte `uboot-ignore` is skipped on the target | `boot/image-fit.c` |
| Hash and signature nodes are found by the prefixes `hash` and `signature` | `boot/image-fit.c` |
| `data-position` wins over `data-offset`, both win over `data`; `data-offset` counts from the total size rounded up to 4 | `boot/image-fit.c`, function `fit_image_get_data` |
| The value of `default` is cut at `#` | `boot/image-fit.c` |
| Keys are children of `/signature`; `required` is compared with `conf` and `image`, anything else counts as not required; without a required key the boot goes on | `boot/image-fit-sig.c`; U-Boot documentation |
| `CONFIG_FIT_REQUIRE_CONFIG_SIGS` (2027.01-rc5, off by default) changes that | `boot/Kconfig` |
| In a string list without a final NUL, `fdt_stringlist_count` fails but `fdt_stringlist_get` returns the entries before the damage | libfdt `fdt_ro.c` |
| `bootm` checks no configuration signature if an image is named, or if the environment variable `verify` is `no` | `boot/image-fit.c`, function `fit_image_load`; `boot/bootm.c` |
| `fit_check_sign` checks one configuration (`-c`, else the default), and succeeds without a key tree or a required key | `tools/fit_check_sign.c`, `tools/image-host.c`, `boot/image-fit-sig.c` |
| `required-mode` other than `any` means all | `boot/image-fit-sig.c` |
| The `algo` of the key must equal the `algo` of the signature for RSA; for a required key the name hint is not used | `lib/rsa/rsa-verify.c` |

The FIT specification says that `data-position` is a machine address; U-Boot adds it to the start of the
FIT. The crate follows U-Boot.

## Public API (sketch)

```rust
pub fn inspect<'a>(fit: &'a [u8], control: Option<&'a [u8]>, policy: &Policy)
    -> Result<Report<'a>, Error>;

impl<'a> Report<'a> {
    pub fn summary(&self) -> &Summary<'a>;
    pub fn findings(&self) -> impl Iterator<Item = &Finding<'a>> + '_;
    pub fn finding(&self, kind: FindingKind) -> Option<&Finding<'a>>;
    pub fn highest_severity(&self) -> Option<Severity>;
    pub fn is_complete(&self) -> bool;
    pub fn fit(&self) -> &Fit<'a>;
    pub fn control(&self) -> Option<&ControlTree<'a>>;
    pub fn control_error(&self) -> Option<Error>;
}
```

`Fit`, `Image`, `Configuration`, `ReferenceProperty`, `HashNode`, `Signature`, `ControlTree`, `Key` and
`Node` give lazy access to everything in the trees.

## Input/output formats

Input: the bytes from the start of the FIT. External data may follow. Optional second input: the control
device tree of U-Boot (`u-boot.dtb`, or the part appended to `u-boot-nodtb.bin`). Version 17 trees only.

Output: `Summary` and at most one `Finding` per kind, with a count and the place of the first occurrence.

## Findings

Severities are the judgement of this project, not of a standard.

| Code | Finding | Severity |
|---|---|---|
| FITI-001 | Input shorter than the total size in the header | Medium |
| FITI-002 | Structure block damaged; nodes after that point were not read | High |
| FITI-003 | Bytes in the structure block after its end token | Low |
| FITI-004 | Property after a subnode (libfdt does not see it) | High |
| FITI-005 | Two sibling nodes with the same name | High |
| FITI-006 | Sibling nodes that differ only in a unit address | High |
| FITI-007 | Node name with `@` | Medium |
| FITI-008 | Property twice in one node | High |
| FITI-009 | Analysis stopped at its work budget | High |
| FITI-010 | No `/images` node, or an empty one | High |
| FITI-011 | Image without data | Medium |
| FITI-012 | External data outside the supplied bytes | Medium |
| FITI-013 | External data that starts inside the tree | Medium |
| FITI-014 | Data properties contradictory or malformed | Medium |
| FITI-015 | External data | Info |
| FITI-016 | Image that no configuration uses | Info |
| FITI-017 | Image without a hash node | High |
| FITI-018 | Hash node without usable algorithm or value | Medium |
| FITI-019 | Hash node that U-Boot is told to ignore (`uboot-ignore`) | High |
| FITI-020 | Image protected by a CRC only | High |
| FITI-021 | Strongest image hash is MD5 or SHA-1 | Medium |
| FITI-022 | Image hash algorithm not judged | Medium |
| FITI-023 | No configurations | Medium |
| FITI-024 | No `default` | Low |
| FITI-025 | `default` leads nowhere | Medium |
| FITI-026 | Configuration without any existing image | Medium |
| FITI-027 | Reference that leads nowhere | Medium |
| FITI-028 | Reference property that is not a list of strings | High |
| FITI-029 | Configuration property of unknown meaning | Low |
| FITI-030 | Nothing is signed | High |
| FITI-031 | Only images are signed, no configuration | High |
| FITI-032 | Some images unsigned while only images are signed | High |
| FITI-033 | Some configurations unsigned | High |
| FITI-034 | Signature node without a value | Medium |
| FITI-035 | Signature algorithm or padding missing or not known | Medium |
| FITI-036 | Signature over a weak hash | Medium |
| FITI-037 | RSA key shorter than the policy asks for | Medium |
| FITI-038 | RSA signature value of the wrong length | Medium |
| FITI-039 | No readable `hashed-nodes`: coverage not recorded | Medium |
| FITI-040 | `hashed-nodes` lacks the root or the configuration | High |
| FITI-041 | Image used by the configuration is not in `hashed-nodes` | High |
| FITI-042 | Hash node of a used image is not in `hashed-nodes` | High |
| FITI-043 | dm-verity node of a used image is not in `hashed-nodes` | High |
| FITI-044 | Cipher or OS-request node is not in `hashed-nodes` | Medium |
| FITI-045 | `sign-images` does not name every reference property | Low |
| FITI-046 | `hashed-strings` missing, malformed or too short | Medium |
| FITI-047 | Control tree not supplied | Info |
| FITI-048 | Control tree not readable | High |
| FITI-049 | Control tree damaged or incomplete | High |
| FITI-050 | Ambiguous nodes or properties around the keys | High |
| FITI-051 | No key in the control tree | High |
| FITI-052 | No key is required | High |
| FITI-053 | Keys required for images only | High |
| FITI-054 | `required` with a value U-Boot does not know | High |
| FITI-055 | Key not required, next to others that are | Info |
| FITI-056 | Any one of several keys is enough | Low |
| FITI-057 | `required-mode` not known | Low |
| FITI-058 | Key incomplete or contradictory | Medium |
| FITI-059 | Key with a weak hash or a short RSA modulus | Medium |
| FITI-060 | No signature of the configuration has the algorithm of a required key | Medium |
| FITI-061 | Signatures present, not verified by this crate | Info |

Whose judgement the algorithm findings are: MD5, RFC 6151 section 2; SHA-1 in signatures and RSA below 2048
bits, NIST SP 800-131A Rev. 2 (sections 3 and 9, Tables 2 and 8), which allows both only for checking old
signatures. SHA-1 as an *image* hash is called weak by this project, because the hash carries the signature
over to the data. A CRC is not a cryptographic hash.

## Invariants

- No panic, `unsafe`, recursion or allocation on any input.
- Every loop is bounded by the input; every nested loop is paid for from one budget before it runs.
- Lookups follow libfdt. Where the consumer would see something else than a reader of the tree, there is a finding.
- An exhausted budget, a damaged tree and an unreadable control tree are findings, never silence.

## Resource limits (estimates)

`Policy::DEFAULT.max_work` is 4,000,000 units; a unit is about one token or 16 bytes of text. `Report` has 61
slots for findings: about 5.3 KiB on 64-bit and 2.9 KiB on 32-bit targets (rounded, counted by hand).

## Error model

`Error` (`#[non_exhaustive]`, `Copy`): `Truncated`, `BadMagic`, `UnsupportedVersion`, `BadTotalSize`,
`BlockOutOfBounds`, `Misaligned`, `NoRootNode`. Only a FIT that cannot be read at all is an error. A bad control
tree is a finding, so that the result for the FIT is not lost.

## Dependencies / features

None. Dev: `proptest = "1"`. Fuzz: `libfuzzer-sys = "0.4"` in a separate crate.

## Licensing rationale

Independent work, MIT OR Apache-2.0. The LICENSE file of the FIT specification is Apache-2.0, but the chapter
files carry `SPDX-License-Identifier: GPL-2.0+`; nothing was copied from them. U-Boot is GPL-2.0+; its sources
were read to learn behaviour, and no code, comment or documentation text was taken or paraphrased closely.
Property names, node names and algorithm names are interface facts.

## Threat model

Both inputs are attacker-controlled. Considered: offsets and lengths beyond the block, missing terminators,
unknown tokens, deep nesting, duplicate nodes and properties, unit addresses, properties hidden after
subnodes, very long lists and names (budget), control characters in names (escaped on output), contradicting data
locations. A FIT that is changed after signing cannot be recognised, because nothing is verified.

## Synthetic examples

1. Kernel and device tree with SHA-256 hashes, one configuration signed with `sha256,rsa2048`, complete
   `hashed-nodes`, a control tree with one key `required = "conf"`: only FITI-061.
2. The same with signatures in the images instead of the configuration: FITI-031.

## Acceptance cases

- Both examples give exactly the listed findings.
- Every finding is triggered by a test, and absent in example 1.
- Truncation at every length never panics.
- Order of duplicates: the first node and the first property are used.
- Budget zero gives FITI-009.
- Property tests and a fuzz target.

## Validation status

NOT_RUN.
