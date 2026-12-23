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
- `SignaturePresent` needs a signature record in the unprotected area with a length that fits.
- No byte of the key area reaches a public type through the trailer: flags and swap type are states, the swap image
  needs a good magic, the swap size also a plausible value and erased padding behind it.
- `Signing` is `Undetermined` unless the walk reached the end. Findings about something that is *missing* are
  raised only then; findings about something that is *there* always.
- `Tlv` has no contents, and `Tlvs` prints positions only.

## Resource limits (estimates)

Two totals of at most 65535 bytes, each with an info header of 4 bytes, and at least 4 bytes per record:
(2 x 65531) / 4 = 32765 records (rounded down). Counters of `u32` cannot overflow.

## Bound for the finding list

There are 64 kinds of findings. Each is raised at most once, except `TRAILER_FLAG_BAD` (2 flags), which gives 65.
`NO_IMAGE`, `LEGACY_MAGIC`, `BIG_ENDIAN_IMAGE` and `UNKNOWN_CONTENT` exclude each other: at most 65 - 3 = 62. The
capacity is 64. More kinds exclude each other, so a new kind still fits, but redo this sum.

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
- **A valid magic locates the fields**, even against the statement of the caller: whoever wrote it used the same
  alignment. With the stated one, key bytes could be read as flags.
- **Without a good magic, a flag counts only if the rest of its field is erased.** MCUboot writes the keys before the
  magic (`swap_misc.c`:148-152), so the magic can be missing while the keys are there.
- **`SWAP_INTERRUPTED` only for the primary slot.** An application that asks for an update writes the same
  swap information into the secondary slot (`bootutil_public.c`:556-573).
- **`NextBoot` stays `Undetermined`** for a request without an image, which MCUboot drops (`loader.c`:562-596), and for
  a bad magic unless the mode is a swap mode. Only those limit the alignment to 8 to 32
  (`bootutil_public.h`:81-84).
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
- Overwrite-only: `next_boot` for the primary slot is `Undetermined`. Fast builds write only the magic there, others
  copy the whole slot (`loader.c`:966-1029). A definite answer may be possible.
- Swap using scratch: with an erased magic in the primary slot, a swap can still be under way, recorded in the scratch
  area or in the status bytes (`swap_scratch.c`:426-457). `next_boot` is `NoChange` then, without a finding.
- `UNKNOWN_CONTENT` shows 4 bytes at the stated image offset. An offset into the trailer shows bytes from there. The same
  holds for the values of a crafted record that lies over the trailer.
- An image signed only with ECDSA P-224 counts as `SignaturePresent`, with `OBSOLETE_SIGNATURE_TYPE`. No build of v2.5.0
  checks it.
- The records needed for compressed images were taken from the comments in `image.h` and from `imgtool`. The
  decompression code of vendors was not read.
- MCUboot publishes sample signing keys. An image signed with one is worthless as protection. Recognising them by key hash
  would be useful, but needs verified hash values.
