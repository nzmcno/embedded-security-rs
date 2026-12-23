# embedded-sec-fit-image-inspect

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

`no_std` inspection of a **supplied** U-Boot FIT image (Flattened Image Tree, often `*.itb` or `fitImage`). It
lists images, configurations, hashes and signatures, and reports what a working boot does not show: images
or configurations without a signature, images that a signature leaves out, and public keys that U-Boot does not
insist on. For your own images before a release, or for flash dumps you are entitled to read.

**"Signature present" does not mean "signature valid".** This crate verifies no signature and calculates no hash.
Anybody can write a FIT that gives no serious finding here. Check signatures with `fit_check_sign` from U-Boot
(step 4 below), and test on the device that a changed image is refused.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (unverified) |

## Features

No Cargo features, no runtime dependencies, no allocation.

## Example

```rust,ignore
use embedded_sec_fit_image_inspect::{inspect, Enforcement, Policy, Severity};

let report = inspect(fit_bytes, Some(control_dtb), &Policy::DEFAULT)?;
for finding in report.findings() {
    println!("{finding}");
    // FITI-041 [high] signature does not list an image that is used:
    //   /configurations/conf-1/signature-1 (ramdisk-1)      (one line in reality)
}
if report.highest_severity() >= Some(Severity::High)
    || !report.is_complete()
    || report.summary().enforcement != Enforcement::Configurations
{
    // do not release
}
```

`examples/inspect_fit.rs` does the same for files on a host, and lists the contents.

## How to use it for a release check

1. Pass the FIT **and** the control device tree of U-Boot, after `mkimage -K` has written the keys into it. Without
   the control tree nobody can say whether U-Boot insists on a signature (`FITI-047`).
2. Treat every High finding, and `is_complete() == false`, as a stop.
3. Read the Medium findings. Some depend on the U-Boot version, see below.
4. Verify the signatures of **every** configuration: `fit_check_sign -f image.itb -k u-boot.dtb -c <configuration>`.
   Without `-c` only the default configuration is checked. Without `-k`, or if no key in that tree is required
   (`FITI-051`, `FITI-052`), the tool says "OK" without checking a signature.

`Enforcement::Configurations` holds only for a U-Boot built with `CONFIG_FIT_SIGNATURE` (for SPL:
`CONFIG_SPL_FIT_SIGNATURE`), and only for boot paths that load a FIT by its configuration. The bytes do not show the
other ways, so close them on the device:

- `bootm <address>:<image>` takes an image by its name. The configuration signature is then not checked.
- The environment variable `verify` set to `no`, or to any text that does not start with 1, `y` or `t`, switches the
  check of the configuration off in `bootm`. An environment that an attacker can write, or an open console, is enough.
- Legacy images and other boot commands.

## Findings

Severities are the judgement of this project, not of a standard. There is at most one finding per kind, with a
count and the first place, so a hostile file cannot flood the output.

| Code | Meaning | Severity |
|---|---|---|
| FITI-001 | Input shorter than the device tree says | Medium |
| FITI-002 | Structure block damaged, the rest was not read | High |
| FITI-003 | Data after the end of the structure | Low |
| FITI-004 | Property after a subnode, invisible to U-Boot | High |
| FITI-005 | Sibling nodes with the same name | High |
| FITI-006 | Sibling nodes that differ only in a unit address | High |
| FITI-007 | Node name with a unit address (`@`) | Medium |
| FITI-008 | Property occurs twice in one node | High |
| FITI-009 | Analysis stopped at its work budget | High |
| FITI-010 | No images | High |
| FITI-011 | Image without data | Medium |
| FITI-012 | External data outside the supplied bytes | Medium |
| FITI-013 | External data starts inside the device tree | Medium |
| FITI-014 | Contradictory or malformed data properties | Medium |
| FITI-015 | External image data | Info |
| FITI-016 | Image that no configuration uses | Info |
| FITI-017 | Image without a hash node | High |
| FITI-018 | Hash node without a usable algorithm or value | Medium |
| FITI-019 | Hash node that U-Boot is told to ignore | High |
| FITI-020 | Image protected by a CRC only | High |
| FITI-021 | Strongest image hash is MD5 or SHA-1 | Medium |
| FITI-022 | Image hash algorithm not judged | Medium |
| FITI-023 | No configurations | Medium |
| FITI-024 | No default configuration | Low |
| FITI-025 | Default configuration does not exist | Medium |
| FITI-026 | Configuration without an existing image | Medium |
| FITI-027 | Reference to an image that does not exist | Medium |
| FITI-028 | Image reference is not a list of names | High |
| FITI-029 | Configuration property of unknown meaning | Low |
| FITI-030 | Nothing is signed | High |
| FITI-031 | Images are signed, but no configuration | High |
| FITI-032 | Image without a signature (only if just images are signed) | High |
| FITI-033 | Configuration without a signature, next to signed ones | High |
| FITI-034 | Signature node without a value | Medium |
| FITI-035 | Signature algorithm or padding missing or unknown | Medium |
| FITI-036 | Signature over a weak hash (MD5, SHA-1, CRC) | Medium |
| FITI-037 | RSA key shorter than the policy asks for | Medium |
| FITI-038 | RSA signature value of the wrong length | Medium |
| FITI-039 | Signature does not record what it covers | Medium |
| FITI-040 | Signature does not list the root or the configuration | High |
| FITI-041 | Signature does not list an image that is used | High |
| FITI-042 | Signature does not list a hash of an image that is used | High |
| FITI-043 | Signature does not list a dm-verity node | High |
| FITI-044 | Signature does not list a cipher or OS-request node | Medium |
| FITI-045 | `sign-images` does not name every image property | Low |
| FITI-046 | `hashed-strings` missing, malformed or too short | Medium |
| FITI-047 | Control tree not supplied, enforcement unknown | Info |
| FITI-048 | Control tree not readable | High |
| FITI-049 | Control tree damaged or incomplete | High |
| FITI-050 | Ambiguous nodes or properties around the keys | High |
| FITI-051 | No public key in the control tree | High |
| FITI-052 | No key is required | High |
| FITI-053 | Keys are required for images, not for configurations | High |
| FITI-054 | Value of `required` that U-Boot ignores | High |
| FITI-055 | Key that is not required, next to one that is | Info |
| FITI-056 | One of several required keys is enough | Low |
| FITI-057 | `required-mode` not known to U-Boot | Low |
| FITI-058 | Key incomplete or contradictory | Medium |
| FITI-059 | Key with a weak hash or a short modulus | Medium |
| FITI-060 | No signature with the algorithm of a required key | Medium |
| FITI-061 | Signatures present, not verified by this tool | Info |

Whose judgement the algorithm findings are:

- MD5: RFC 6151, section 2.
- SHA-1 in signatures, and RSA below 2048 bits: NIST SP 800-131A Rev. 2, which allows both only for checking old
  signatures. The limit can be changed with `Policy::with_min_rsa_bits`.
- SHA-1 as an *image* hash: this project. The signature covers the hash, not the data, so the hash has to
  resist collisions as well.
- `sm3_256` is not judged.

## What depends on the U-Boot version

Read in the U-Boot sources at the tags v2025.10 to v2027.01-rc5 (not every tag in between).

- **`hashed-nodes` (FITI-039 to FITI-044).** The list is written by the signer and is itself not protected. U-Boot
  up to 2026.01 trusts it (CVE-2026-46728): an image that is missing from it is started unprotected. From 2026.04
  U-Boot builds the list itself, so a missing image makes the signature invalid. Both are worth fixing. A complete
  list is **no proof** of coverage, because it can be changed after signing.
- `mkimage` up to 2026.10 signs only `kernel`, `fdt` and `script` unless `sign-images` names more. A ramdisk or
  firmware is then missing (FITI-041).
- FITI-044 for OS requests (`compatible = "vbe,..."`): the FIT specification wants them signed, the U-Boot versions
  read do not do it. An image signed with today's `mkimage` that has such nodes gets this finding.
- Unit addresses: refused since 2021.04 if `CONFIG_FIT_FULL_CHECK` and `CONFIG_FIT_SIGNATURE` are set
  (CVE-2021-27138).
- `CONFIG_FIT_REQUIRE_CONFIG_SIGS` (seen in 2027.01-rc5, off by default) makes U-Boot insist on signatures without a
  required key. FITI-051 and FITI-052 do not know about it.

## Which of two is used

Lookups follow libfdt: the first node and the first property of a name. A name without `@` also finds a node with
a unit address, whichever comes first. `Fit::images` and `Node::children` show all of them. `kernel@1` next to
`kernel@2` gives only FITI-007, not FITI-006, although `kernel` finds the first of them.
Data: `data-position` before `data-offset` before `data`, as in U-Boot.

## Differences from U-Boot

- Not checked although U-Boot checks it: the memory reservation block, `description` and `timestamp` of the root
  node, 8-byte alignment of the tree, the limits on nesting, number of signed nodes and signature size.
- Property names of more than 255 bytes count as damage. The Devicetree Specification allows 31 characters.
- A root node after a leading NOP token is found.
- Reading stops at the first defect of the structure block, for all nodes. libfdt stops only where it walks into
  the defect.
- A reference list with a damaged end (FITI-028) is not read at all. U-Boot can still use the names in front of the
  damage, and neither the signer nor U-Boot since 2026.04 then covers the images.
- Cipher nodes are found by the name `cipher`, as in U-Boot. The FIT specification also shows `cipher-1`.
- A key without `rsa,exponent` counts as incomplete (FITI-058). U-Boot then uses 65537.
- RSA lengths other than 2048, 3072 and 4096 bits give no finding of their own. U-Boot does not know them and refuses
  such a signature.
- References that lead nowhere are a finding. The FIT specification asks a verifier to reject them; U-Boot skips them.
- `default`: only the part before `#` is looked up. Overlay configurations after it are not checked.
- `data-position` counts from the start of the FIT, as U-Boot does it. The FIT specification describes a machine
  address.
- The comparison of `algo` between key and signature (FITI-060) is that of U-Boot's RSA code, applied to every
  algorithm. U-Boot's ECDSA code does not compare the two, so for ECDSA the finding can be a false alarm.

## Limitations

- No signature verification, no hash calculation, no check of the key numbers, of their length or of the ECDSA curve.
- The length of ECDSA signature values is not judged.
- Keys with `required = "image"` are not compared with the image signatures.
- Whether a signature was made with a certain key is unknown. `key-name-hint` is only a hint.
- No rollback check: a FIT has no version that U-Boot compares by itself.
- `type`, `arch`, `os` and `compression` are shown, not judged.
- FITI-046 looks at the names of properties in the root node, the configuration, its images and their hash nodes, not at
  those in dm-verity, cipher and OS-request nodes.
- Duplicate nodes are searched below the root, `/images`, `/configurations`, each image, each configuration and
  each hash and signature node. In the control tree only `/signature` and the keys are searched.
- Version 17 device trees only. No legacy uImage.
- An encrypted flash dump has to be decrypted first.

## Resource use (estimates, not measurements)

- No heap, no recursion. `Report` takes about 5.3 KiB on 64-bit and 2.9 KiB on 32-bit targets (rounded, counted by
  hand). `inspect` builds it on the stack and may need room for two copies of the list of findings.
- Time grows with the input size, plus at most `Policy::max_work` units (4,000,000 by default) for checks that compare
  nodes. A unit is about one token or 16 bytes of text. If the budget runs out there is `FITI-009`. The default is enough
  for about 150 images with 150 signed configurations (rough estimate, the work grows with the square). For larger
  files, such as a kernel with the device trees of all boards, raise it with `Policy::with_max_work` on a host.
- The device tree must be one `&[u8]`. External data can be left out; then `FITI-012` appears.

## Reused crates vs. new code

- Reused: none at runtime.
- New: a bounded device tree walker and the findings. `dtoolkit` 0.6.0 would have been a good base, but it needs
  Rust 1.88 and rejects the whole tree at the first defect. The other `no_std` parsers read have `unsafe`
  constructors, panic, or end silently at a defect. No crate that reports on FIT signatures was found. See
  `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
