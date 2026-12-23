# Design

`src/bytes.rs` reads, `src/image.rs` and `src/footer.rs` find the blocks, `src/descriptor.rs` splits the list,
`src/assess.rs` judges. `src/cmdline.rs` and `src/key.rs` judge their part. `src/coverage.rs` answers questions about
one partition.

## Decisions

1. **The role is mandatory.** Flags in a chained structure make libavb reject the image, in the top level they
   switch verification off, in an embedded structure nobody reads them. A default would be wrong for two of
   three cases.
2. **Errors for the frame, findings for the contents.** If the blocks cannot be found, nothing was judged, and
   `Result` makes it impossible to overlook. This covers a missing vbmeta.
3. **Stricter than libavb in three places**, see the README. In each of them libavb goes on with something the
   signature may not cover, or ignores data without a message.
4. **A fixed table for findings.** One place per kind, with a count and the first position. Hostile input cannot
   push a finding out. The price is that only the first position is known.
5. **No signature verification.** RSA with the AVB padding would need the `rsa` crate and a heap, and a valid
   signature says nothing without the key of the device. Host tools do it already.
6. **Names only through `Display`.** A finding has the offset; the caller gets the name from the descriptor
   there and decides whether to print it.
7. **At most 256 descriptors.** The search for repeated names is quadratic. libavb handles at most 32 partitions,
   so 256 leaves room for properties. Names above 31 bytes are not compared, they are already invalid.
8. **The command line is judged by words, not by the rules of the kernel for quotes.** The options of a
   device mapper table are inside quotes, and they are what matters.
   A quote that is not closed is a finding of its own, `AVB-CMDLINE-QUOTE-OPEN`: what follows it is then part of one
   value for the kernel.
9. **Text that does not apply is reported as Low.** avbtool writes two command lines, one for each state of the
   hashtree flag. Only the one for the present state counts, and only for the top level the state is known.
10. **The first process.** `init=/init` and `rdinit=/init` are Info, because Android documents `init=/init` for devices with
    system-as-root. This differs on purpose from `embedded-sec-uboot-env-audit` and
    `embedded-sec-device-tree-audit`, where every named program is Low. Any other program is Low here too.
11. **Shells.** The list is the same as in those two packages, because AVB is also used outside Android. `toolbox` is
    not in it: Android's documentation names mksh as the shell and lists only single tools in `toolbox`.
12. **`selinux=no` is unclear (Medium), not off.** The kernel documents only 0 and 1 for `selinux=` and `enforcing=`. With
    another text it may keep its default. Other numbers, such as `enforcing=2`, are unclear too, because their meaning is
    not documented. `embedded-sec-uboot-env-audit`, `embedded-sec-device-tree-audit` and
    `embedded-sec-kernel-config-audit` judge this the same way.
13. **Words behind `--` are judged like the others.** The kernel stops there, but the first process and the programs of an
    initramfs can read the whole line. A finding too many is better than a missed one.
14. **Spellings of dm-verity options.** Any case, and a hyphen counts as an underscore, as in the related packages. They
    are found as words, in `dm=`, `dm-mod.create=` and the two option lists of systemd.

## Digests of the test keys

Method, with standard tools and no code of this project: `openssl rsa -modulus` prints n; `bc` computes
-1/n mod 2^32 and R² mod n with R = 2^bits; bits, inverse, n and R² are written as big-endian numbers with fixed
length, 520, 1032 or 2056 bytes; `shasum` computes SHA-256 and SHA-1. SHA-1 was compared with
`avbtool_unittest.cc` for three keys, SHA-256 with `avb_slot_verify_unittest.cc` for one and with the U-Boot
documentation for one. The same method gave the other two, for which no published value was found. The table is in
the specification.

`testkey_rsa4096` matters most: default builds of the Android Open Source Project sign with it.

## Bounds

Every loop runs over a slice of the input or over a fixed table. `Descriptors` moves forward by at least 16
bytes. Additions of offsets are checked in `src/bytes.rs`; offsets in findings use saturating additions and are only
printed.

## Threat model

Hostile input that wants to crash the tool or to look clean. Ways to look clean that were considered: a
missing or erased structure; a wrong length that hides later descriptors; fields outside the signed block; an
unknown tag; a repeated name with another digest; an empty digest; a signature or digest of zeros; weak
options in quotes, tables or behind a NUL; a required version that is too low. Not covered: a forged signature.

## Alternatives rejected

- `android-doctor` as a dependency: it is a binary without a library.
- Bindings to libavb: C code, needs a heap, and it stops at the first defect.
- One `Policy` with `ImageRole::Unknown`: every finding about flags would become "unknown".
