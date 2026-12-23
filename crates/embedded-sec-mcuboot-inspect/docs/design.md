# Design

## Problem

Tell the owner of an MCUboot image or slot what the bootloader will see, and what an attacker could change
without being noticed.

## Non-goals

No signature or hash verification, decryption, signing, flash access, or view of two slots together.

## Evidence of gap (links, date checked)

Checked 2026-12-23 through the crates.io API and crate sources. Negative search results are not proof of
absence. The full table is in `../../specifications/mcuboot-inspect.md`.

- `mcuboot-meta` 0.1.5 (https://crates.io/crates/mcuboot-meta): std, skips the protected area, fails for
  images without ECDSA signature, no trailer.
- `mcumgr-toolkit` 0.21.1 (https://crates.io/crates/mcumgr-toolkit): version and hash only, std.

## Sources

MCUboot v2.5.0, https://github.com/mcu-tools/mcuboot/tree/v2.5.0 . Paths as in the specification.

| Fact | Place |
|---|---|
| Magic values, flags, types, structures | `image.h`:49-188 |
| Header size checks | `bootutil_priv.h`:445-524 |
| Walk over the records | `tlv.c`:44-244 |
| Conflicting flags | `bootutil_loader.c`:70-112 |
| Hash, key, signature, marker, allow list, counter | `image_validate.c`:64-193, 311-566 |
| Stored counter | `bootutil_img_security_cnt.c`:67-101 |
| Dependencies | `loader.c`:300-362 |
| Encryption key record and lengths | `encrypted.c`:579-634; `enc_key_public.h`:67-113 |
| Trailer offsets | `bootutil_misc.h`:28-64 |
| Trailer magic, flags, swap information, decision table | `bootutil_public.c`:60-79, 105-150, 217-284 |
| Keys in the trailer | `bootutil_misc.c`:148-156, 328-352; `docs/encrypted_images.md`:132-139 |
| Order of trailer writes when a swap starts | `swap_misc.c`:106-156 |
| Resumed swap | `swap_move.c`:339-345; `swap_offset.c`:410-416 |
| Erased slot after a failed test, direct-xip | `loader.c`:2287-2299 |
| Status values 1 to 3 | `bootutil_priv.h`:155-157; `loader.c`:447 |
| `--clear` sets the flag only | `image.py`:786 |
| Allow list on by default | `boot/zephyr/Kconfig`:1329-1331 |

## Structure

| Module | Task |
|---|---|
| `bytes`, `error` | Checked reads, error type |
| `context` | Facts from the caller |
| `view` | Usable part of the input; whole slot or not |
| `header`, `tlv` | Decoded types |
| `walk` | Position of the TLV area, iterator |
| `summary` | What the records say as a whole |
| `trailer` | Trailer, state at the next boot |
| `finding`, `inspect` | Findings and the report |

## Invariants

- No panics, `unsafe`, recursion or allocation. Offsets go through `bytes`; sums are checked or saturate.
- `Signing` is `Undetermined` unless the walk reached the end. Findings about something that is *missing* are
  raised only then; findings about something that is *there* always.
- `Tlv` has no contents, and `Tlvs` prints positions only.

## Resource limits (estimates)

Two totals of at most 65535 bytes, each with an info header of 4 bytes, and at least 4 bytes per record:
(2 x 65531) / 4 = 32765 records (rounded down). Counters of `u32` cannot overflow.

## Bound for the finding list

There are 63 kinds of findings. Each is raised at most once, except `TRAILER_FLAG_BAD` (2 flags). Even if all
could occur together, that is 64, the capacity.

## Error model

Only an input without the 32 header bytes is an error. Everything else is a finding.

## Dependencies and features

None. Dev: `proptest` 1. Fuzz: `libfuzzer-sys` 0.4 in a separate crate.

## Decisions

- **No verification feature.** It needs the public key, a crate per algorithm, the hash type of the build and a
  way to handle encrypted images. Half of it, such as a hash check alone, would invite the wrong conclusion:
  a matching hash proves nothing about the origin.
- **`Signing` instead of a `bool`.** "Cannot tell" must differ from "not signed".
- **Full 16-bit types.** `imgtool verify` looks at the low byte only, the bootloader at both.
- **The area of a record follows MCUboot's rule**, including the odd case of a record without contents at the end
  of the protected area.
- **A record over the area border is High**: the signature does not cover its end, so the bytes behind
  the border decide what the rest of the walk finds.
- **Whole slot or image file** is asked, not guessed, except for a valid magic at the end. 16 matching
  bytes do not occur there by chance.
- **With a stated alignment, a magic for another one is not "good"**, because the bootloader compares all
  16 bytes.
- **The key area** is judged by the number of bytes that are neither erased nor a swap status. The threshold of
  8 is an own choice. A random key of 16 bytes has 16 x 252/256 = 15.75 such bytes on average.
- **Unknown update mode**: the key search covers both layouts. The word below swap_info is not shown as swap
  size, because it holds TLV sizes with swap using offset.
- **RSA-2048 is Low.** NIST accepts it through 2030, and MCUboot supports it.

## Threat model

The input is untrusted. A crafted image can carry any well-formed record, so "present" is all that can be
said. Considered: overflow, records that move the walk, properties outside the signed area, duplicates, unknown types that
resemble known ones, data hidden behind the image, and keys left in the trailer.

## Open questions

- No real image or slot dump was available for comparison.
- What an overwrite-only bootloader leaves in the primary trailer was not examined; `next_boot` is
  `Undetermined` there.
- The records needed for compressed images were taken from the comments in `image.h` and from `imgtool`. The
  decompression code of vendors was not read.
- MCUboot publishes sample signing keys. An image signed with one is worthless as protection. Recognising them by key hash
  would be useful, but needs verified hash values.
