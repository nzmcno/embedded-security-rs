# embedded-sec-avb-vbmeta-inspect

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Reads Android Verified Boot (AVB 2.0) metadata from a byte slice, without a heap, and lists what
weakens it or makes a device refuse it. For developers who want to check their own device image
before release. AVB is also used outside Android, for example by U-Boot.

## Read this first

- **No signature is verified.** "Signed" here means that a signature is there, not that it is valid.
  The feature `sha2` compares hashes, and anyone who changes an image can compute those again.
- **A report without High findings is not an approval.** The limitations below name what is not seen.
- **The device is not in the image.** Whether it is locked, which key its bootloader trusts and which
  rollback index it has stored cannot be told from here. An unlocked device can start images that fail.
- **You must say what the structure is** (`ImageRole`). Flags count only in the top-level vbmeta, and a
  structure behind a footer is often unsigned on purpose.
- Judge every part: the top-level vbmeta and each chained partition. One input is one structure.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (library; the dev-dependency `proptest` can need a newer one) |

ESP32 chips do not use AVB. The crate is `no_std` so that small tools and bootloaders can use it.

## Features

| Feature | Default | Effect |
|---|---|---|
| `sha2` | no | Compares the stored hash with header and auxiliary block, and the keys with the published AVB test keys. RustCrypto `sha2` 0.10 |
| `alloc` | no | Reserved; no allocating API today |
| `std` | no | Implies `alloc`; reserved |

**Enable `sha2` for a check before release.** Without it a test key is not found; the report then says
`AVB-TEST-KEY-NOT-CHECKED` and `AVB-HASH-NOT-CHECKED`.

## Example

```rust,ignore
use embedded_sec_avb_vbmeta_inspect::{
    assess, parse_vbmeta, CheckedBy, ExpectedPartition, ImageRole, Policy,
};

let image = parse_vbmeta(&vbmeta_img)?; // an error means that nothing was judged

let partitions = [
    ExpectedPartition::new("boot", CheckedBy::Bootloader),
    ExpectedPartition::new("system", CheckedBy::OperatingSystem),
];
let policy = Policy::new(ImageRole::TopLevel)
    .with_expected_key(&release_key) // from `avbtool extract_public_key`
    .with_minimum_rollback_index(index_of_last_release)
    .with_expected_partitions(&partitions);
for entry in assess(&image, &policy).iter() {
    log(entry.code(), entry.severity(), entry.place(), entry.count());
}
```

- `parse_partition` reads a partition image with a footer. `parse_footer` needs only the last 64 bytes, for
  partitions that do not fit into memory.
- `coverage` says which descriptor names a partition.
- `compare_digest` compares a hash descriptor with a digest that you computed over the salt and the partition.
- `published_test_key` looks up a SHA-256 digest that you computed yourself.
- `examples/inspect_vbmeta.rs` prints a report for a file on a host.

| `ImageRole` | Use it for |
|---|---|
| `TopLevel` | The partition `vbmeta` |
| `Chained` | A partition that a chain descriptor names, for example `vbmeta_system`; also a partition that is started without `vbmeta`, such as recovery on some devices |
| `Embedded` | A partition with a footer that no chain descriptor names. libavb does not read this structure; only the copy of its descriptors in a signed vbmeta counts |

## Findings

Codes are stable; `AVB-` is left out here. An entry has a count and the first place. Offsets count from the
start of the vbmeta structure.

| Severity | Codes |
|---|---|
| High | `ALGORITHM-NONE`, `ALGORITHM-UNKNOWN`, `HASH-LENGTH`, `HASH-MISMATCH`, `SIGNATURE-LENGTH`, `SIGNATURE-BLANK`, `KEY-MISSING`, `KEY-SIZE`, `KEY-MALFORMED`, `KEY-UNEXPECTED`, `TEST-KEY`, `BLOCK-ALIGNMENT`, `RELEASE-STRING`, `TOO-LARGE`, `FLAG-HASHTREE-DISABLED`, `FLAG-VERIFICATION-DISABLED`, `FLAGS-IN-CHAINED`, `ROLLBACK-BELOW-MINIMUM`, `ROLLBACK-LOCATION-RANGE`, `ROLLBACK-LOCATION-SHARED`, `NOTHING-COVERED`, `PARTITION-NOT-COVERED`, `PARTITION-WRONG-KIND`, `NAME-INVALID`, `DESCRIPTORS-DAMAGED`, `DESCRIPTOR-MALFORMED`, `DESCRIPTORS-LIMIT`, `HASH-ALGORITHM`, `HASHTREE-ALGORITHM`, `HASHTREE-GEOMETRY`, `DIGEST-LENGTH`, `DIGEST-BLANK`, `COVERS-NOTHING`, `CHAIN-NOT-TOP-LEVEL`, `CMDLINE-VERITY-WEAK`, `CMDLINE-SELINUX-OFF`, `CMDLINE-SHELL`, `CMDLINE-ENCODING` |
| Medium | `ALGORITHM-MLDSA`, `VERSION-NEWER`, `VERSION-UNDERSTATED`, `FLAGS-UNKNOWN`, `ROLLBACK-ZERO`, `ROLLBACK-VERY-HIGH`, `PARTITION-TWICE`, `NAME-SLOT-SUFFIX`, `DESCRIPTOR-UNKNOWN`, `PROPERTY-MALFORMED`, `HASHTREE-SHA1`, `HASHTREE-CHECK-ONCE`, `PERSISTENT-DIGEST`, `PERSISTENT-WITH-AB`, `FOOTER-GEOMETRY`, `CMDLINE-CHECK-ONCE`, `CMDLINE-VALUE-UNCLEAR`, `CMDLINE-STATE-CLAIM`, `CMDLINE-NUL`, `CMDLINE-QUOTE-OPEN` |
| Low | `FLAGS-IGNORED`, `ROLLBACK-LOCATION-IGNORED`, `RESERVED-NONZERO`, `UNUSED-BYTES`, `TRAILING-BYTES`, `PROPERTY-TERMINATOR`, `SALT-MISSING`, `HASHTREE-VERSION`, `HASHTREE-NOT-STORED`, `CMDLINE-VERITY-FIXED`, `CMDLINE-INACTIVE`, `CMDLINE-INIT-REPLACED` |
| Info | `SIGNATURE-NOT-VERIFIED`, `HASH-NOT-CHECKED`, `TEST-KEY-NOT-CHECKED`, `KEY-NOT-COMPARED`, `ROLLBACK-NOT-COMPARED`, `PARTITIONS-NOT-COMPARED`, `EMBEDDED-NOT-READ`, `CHAIN-NOT-FOLLOWED`, `DO-NOT-USE-AB`, `FOOTER-MISSING`, `CMDLINE-INIT`, `CMDLINE-OTHER` |

Severities are this crate's own judgement. Conditions and sources:
`../../specifications/avb-vbmeta-inspect.md`.

## Before you change something because of a finding

Some of these changes cannot be taken back on a device. Try them on a device that you can recover.

- **`ROLLBACK-ZERO`, `ROLLBACK-BELOW-MINIMUM`: raising the index is final.** Once a locked device has stored a
  higher index, it refuses every image with a lower one, also an older image that you need for repair.
  Unlocking and locking can reset it, but erases user data, and many devices cannot be unlocked. Raise the index in
  small steps, only for a release that closes a vulnerability, and test it first. The bootloader should store
  it only after the new system has started successfully. Index 0 is right for a first release if you plan how
  to raise it later.
- **`ROLLBACK-LOCATION-SHARED`, `ROLLBACK-LOCATION-RANGE`:** a device in the field already has indexes stored. Look
  at what is stored in the new location before you move a partition to it.
- **`ROLLBACK-VERY-HIGH`:** do not let a locked device store such an index. Every later release would need one that is
  at least as high.
- **Locking a device:** first check that it accepts the image. A locked device that refuses its image does not
  start, and unlocking it again erases user data or is not possible.
- **`PERSISTENT-DIGEST` of a hash descriptor:** a locked device without a stored digest takes over the one of the
  partition it finds. After that the partition cannot be changed any more, not even by an update. Write the right contents before the first start.
- **`TEST-KEY`, `KEY-UNEXPECTED`: do not simply sign with another key.** A locked device refuses an image whose key
  its bootloader does not trust. The bootloader must know the new key first. For a chained partition, the
  chain descriptor and the partition must change together.
- **`HASHTREE-SHA1`:** give avbtool `--hash_algorithm sha256` when you add the hashtree footer. The root digest changes, so
  the top-level vbmeta must be made again and both shipped together. The kernel needs the algorithm too.
- **Flags and `CMDLINE-*`:** a system that has never run with verity or SELinux enforced may not start with them.
  Test before you ship.
- **`VERSION-UNDERSTATED`:** a higher required version makes older bootloaders refuse the image. Check which
  libavb your devices have.
  `avbtool make_vbmeta_image` of AVB 1.4 does not raise the version for ML-DSA by itself, so this finding is normal there.
- **`ALGORITHM-MLDSA`:** a bootloader without ML-DSA refuses the image.

## Differences from libavb

- A footer with the right magic and wrong contents is an error here. libavb looks at offset 0 instead.
- Descriptors outside the auxiliary block are an error here, because the signature does not cover them.
- After a wrong length in the descriptor list, libavb ignores the rest without a message. Here it is High.
- libavb checks names of partitions only when it uses them. Here all are checked.
- UTF-8 is checked with the rules of Rust. libavb accepts a few sequences that are not valid, such as overlong ones.
- `Chained` with `KEY-NOT-COMPARED`: libavb compares the key with the chain descriptor. Pass
  `ChainPartitionDescriptor::public_key()` to `with_expected_key` to do the same.

## Limitations

- libavb gives no error if a partition has no descriptor. The bootloader must notice that. This crate finds it
  only for partitions in `with_expected_partitions`.
- Names are compared without slot suffix; `boot` and `boot_a` are different names here.
- Not judged: FEC fields, public key metadata (`libavb_cert`), the meaning of properties, repeated property keys
  (libavb uses the first), fields of the header that overlap, the strength of RSA with 2048 bits, R² in an RSA
  key, and whether `image_size` fits the partition or the footer.
- Command lines on Android, read in the source of AOSP on 2026-12-23: `init` sets SELinux to enforcing whatever
  `enforcing=` says. Only `androidboot.selinux=permissive` changes that, and only in builds that allow it (user builds
  normally do not). The findings are High all the same, because the image does not show the build, and because
  other systems use `enforcing=` as it stands.
- Behind a quote that is not closed (`CMDLINE-QUOTE-OPEN`), the kernel takes later parameters, also those that the
  bootloader adds, as part of one value. The words there are judged all the same, so findings about them may not
  apply. Each descriptor is judged by itself; a quote in the next command line can close the one before it.
  Backslashes in a device mapper table are not resolved.
- Command lines: only the parameters named in the specification are judged. `CMDLINE-OTHER` counts the
  rest. The bootloader adds its own text, which is not in the image. The tables in `dm=` and `dm-mod.create=`,
  `systemd.verity_root_options=` and `systemd.verity_usr_options=` are searched only for the two options `ignore_corruption` and `check_at_most_once`. Parameters such as `dm_verity.require_signatures`,
  `systemd.verity` or `module.sig_enforce` count as `CMDLINE-OTHER`; `embedded-sec-uboot-env-audit` judges some of them.
- With the flag "verification disabled", libavb uses no descriptor at all. They are judged here all the same.
- The table of test keys has five RSA keys of AVB. ML-DSA test keys and keys of vendors are not in it.
- `HASHTREE-ALGORITHM` can also mean an algorithm that is good but not known here.
- Trailing bytes are looked at behind the structure as you passed it, so with a footer not beyond
  `vbmeta_size`. Any mix of 0x00 and 0xFF counts as empty.
- Based on AVB 1.4 (AOSP, August 2026). Vendors change libavb.

## Output and secrets

`Debug`, errors and findings contain no text from the image: no partition names, properties, command lines,
release string, salts, digests or keys. They contain numbers, offsets and lengths; in a damaged image a number can be
anything. `PartitionName` has a `Display`, so a name appears only if you print it. It shows 1 to 31 characters of
`A-Z a-z 0-9 _ - .`, otherwise the length. In a damaged image other short text can be in that place.
Accessors such as `PropertyDescriptor::value()` and `KernelCmdlineDescriptor::text()` return the contents, which can
hold credentials.

## Resource use (estimates, not measurements)

- `VbmetaImage`: about 160 bytes on 32-bit and 260 bytes on 64-bit targets. It borrows the input and is `Copy`.
- `Report`: 82 places, about 1 KB on 32-bit and 2 KB on 64-bit targets, returned by value.
- No heap, no recursion. Work is linear in the input, plus at most 256 x 256 comparisons of short names and 256
  per expected partition. With `sha2`, header, auxiliary block and keys are hashed once.
- libavb loads at most 64 KiB, so that much input is enough for a vbmeta partition.

## Reused crates vs. new code

- `sha2` (RustCrypto) computes hashes, only with the feature `sha2`.
- New: reading the format and the findings. No library crate for it was found on crates.io on 2026-12-23.
- `android-doctor` is a host program that also verifies signatures and partition hashes, as does
  `avbtool verify_image`. Use one of them in addition; this crate does not replace that check.

The comparison with versions and licences is in the specification.

## License

Licensed under either of MIT or Apache-2.0 at your option.
