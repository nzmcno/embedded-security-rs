# Specification: embedded-sec-mcuboot-inspect

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-45 |

## Problem

MCUboot is a bootloader for microcontrollers. Zephyr uses it, and it has an ESP32 port. It decides from a
header, a list of TLV records and a slot trailer whether an image is started, replaced or
reverted. Mistakes there are easy to miss: `imgtool sign` without a key produces a file that boots on a
bootloader without signature check and looks like any other "signed" file.

The owner of a device holds a **supplied** image file or a dump of a slot and asks:

1. Is this an MCUboot image, and is its structure sound?
2. Does it carry a signature, or only a hash that anyone can recompute?
3. Is there a security counter, and is it in the part that the signature covers?
4. Do flags and records agree (encryption, compression, dependencies)?
5. What will the bootloader do with this slot at the next boot, as far as one slot can show it?

## Non-goals

- **No signature check and no hash calculation.** "Signature present" does not mean "signature valid".
  `imgtool verify` with the public key does that.
- No decryption, no key extraction, no output of record contents or trailer key bytes.
- No signing, no changes to images, no flash access.
- No view of two slots together. MCUboot decides from both; see "Next boot".
- No analysis of images for big-endian targets or with the magic from before MCUboot 1.0.

## Evidence of gap

Checked 2026-12-23 with the crates.io API (`https://crates.io/api/v1/crates?q=<terms>`), terms:
`mcuboot`, `imgtool`, `zephyr image`, `firmware image header`, `mcumgr`, `bootloader image trailer`,
`signed firmware tlv`, `bootutil`. Negative search results are not proof of absence.

| Crate / tool | Version | URL | What it does | What is missing | License |
|---|---|---|---|---|---|
| mcuboot-meta | 0.1.5 | https://crates.io/crates/mcuboot-meta | Reads header and TLVs of a file | std, path based, edition 2024. Skips the protected area. Fails unless ECDSA signature, key hash and SHA-256 are all present, so it cannot describe an unsigned image. `ROM_FIXED` is 0x40 and the UUID types are 0x80/0x81, unlike MCUboot (0x100, 0x74/0x75). No trailer, no findings | MIT OR Apache-2.0 |
| mcumgr-toolkit | 0.21.1 | https://crates.io/crates/mcumgr-toolkit | Device management; `src/mcuboot/image/mod.rs` reads version and hash | std, Rust 1.89, nothing beyond those two values | MIT OR Apache-2.0 |
| pamoja-update | 0.2.1 | https://crates.io/crates/pamoja-update | Update format of its own | The MCUboot magic does not occur in its sources | MIT |
| embedded-sec-firmware-metadata | this repository | `../crates/` | ESP-IDF image format | Not MCUboot | MIT OR Apache-2.0 |
| imgtool (Python) | v2.5.0 | https://github.com/mcu-tools/mcuboot/tree/v2.5.0/scripts | Reference tool: sign, verify, dumpinfo | Python; `verify` ignores the high type byte and checks no bounds; prints fields, does not assess them | Apache-2.0 |

`nishikaze`, `rblhost`, `mcumgrctl`, `rollcall*` and `fat-toolkit-*` were judged by their description only.

**Decision: CREATE.** No checked crate offers `no_std` parsing of the protected area, the trailer, or
findings.

## Format facts

Source: MCUboot v2.5.0 (Apache-2.0), commit 725d63c9d5bc1bb572d802e7a768daf504186daf. Base URL
`https://github.com/mcu-tools/mcuboot/blob/v2.5.0/`. Files without a path are in
`boot/bootutil/src/`; `image.h`, `bootutil_public.h` and `enc_key_public.h` in
`boot/bootutil/include/bootutil/`; `image.py` in `scripts/imgtool/`. Facts only, no code copied. All integers
are little-endian.

### Header (`image.h`:49-55, 149-176)

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic 0x96F3B83D. 0x96F3B83C is the older layout, 0xFFFFFFFF erased flash |
| 4 | 4 | load address |
| 8 | 2 | header size, at least 32 |
| 10 | 2 | size of the protected TLV area with its info header, 0 if there is none |
| 12 | 4 | image size without header |
| 16 | 4 | flags |
| 20 | 8 | version: major u8, minor u8, revision u16, build u32 |
| 28 | 4 | padding |

Flags (`image.h`:61-83): PIC 0x1 ("not supported"), AES-128 0x4, AES-256 0x8, NON_BOOTABLE 0x10,
RAM_LOAD 0x20, ROM_FIXED 0x100, LZMA1 0x200, LZMA2 0x400, ARM_THUMB filter 0x800.

MCUboot refuses a header smaller than 32 bytes and sizes that overflow 32 bits or do not fit into
the slot (`bootutil_priv.h`:445-483), both AES flags together and both LZMA flags together
(`bootutil_loader.c`:70-112), and NON_BOOTABLE images (`bootutil_public.c`:787).

`imgtool -e big` writes the header big-endian; read as little-endian the magic is 0x3DB8F396.

### TLV area (`image.h`:99-147, 178-188; `tlv.c`:44-244)

```text
header_size + image_size    info 0x6908, total   protected area, optional
                            records
+ protected size            info 0x6907, total   unprotected area, required
                            records
```

An info header is magic u16 and total u16; the total includes these 4 bytes. A record is type u16,
length u16 and the contents; the length excludes these 4 bytes. Hash and signature cover header, image
and protected area (`docs/design.md`:159-164), not the unprotected area.

How MCUboot walks the records:

- The header field must equal the total of the protected area, or be 0 if there is none.
- The walk is one stream from the first record to the end of the unprotected area. It skips the second
  info header only if a record ends exactly there. A record that runs over that border is
  accepted in a full walk, and everything behind it is read at shifted positions.
- A record is "protected" if its *contents* start before the end of the protected area. A record without
  contents at the very end of that area therefore counts as unprotected.
- A record beyond the end is an error, and the image is refused. v2.4.0 and v2.1.0 lack this check.

| Type | Name | Length |
|---|---|---|
| 0x01 / 0x02 | KEYHASH / PUBKEY | length of the hash / variable |
| 0x10, 0x11, 0x12 | SHA256, SHA384, SHA512 | 32, 48, 64 |
| 0x20, 0x23 | RSA2048_PSS, RSA3072_PSS | 256, 384 |
| 0x21 | ECDSA224, "not supported anymore" | variable |
| 0x22 | ECDSA_SIG, P-256 or P-384, the type does not say which | variable, at most 128 (`image_validate.c`:85) |
| 0x24 | ED25519 | 64 |
| 0x25 | SIG_PURE | 1, value 1 |
| 0x30 | ENC_RSA2048 | 256 |
| 0x31 | ENC_KW | 24 (AES-128), 40 (AES-256) |
| 0x32 | ENC_EC256 | 113, 129 |
| 0x33 | ENC_X25519 | 80, 96 |
| 0x34 | ENC_X25519_SHA512 | 112, 128 |
| 0x40 | DEPENDENCY | 12: image u8, 3 padding, version |
| 0x50 | SEC_CNT | 4 |
| 0x60 | BOOT_RECORD | variable |
| 0x70, 0x71, 0x72, 0x73 | DECOMP_SIZE, DECOMP_SHA, DECOMP_SIGNATURE, COMP_DEC_SIZE | 4, hash, variable, 4 |
| 0x74, 0x75 | UUID_VID, UUID_CID | 16 |
| low byte 0xA0 to 0xFF, except 0xFFFF | vendor | any |

Encryption lengths: `enc_key_public.h`:67-113.

### What MCUboot does with the records (`image_validate.c`)

| Fact | Lines |
|---|---|
| A build knows one signature type and one hash type | 64-93 |
| The hash record of that type must exist; every one is compared; another type is ignored | 346-367, 559 |
| KEYHASH or PUBKEY chooses the key for the next signature; without a known key the signature is ignored, unless the key is built in | 370-408 |
| The key is forgotten after each signature; the last checked signature decides | 418, 438 |
| "Pure" builds need SIG_PURE; the first one counts, length 1 and value 1 | 130-161 |
| Allow list for unprotected records, only with `MCUBOOT_USE_TLV_ALLOW_LIST` (default in the Zephyr port): key, hash, signature, encryption | 169-193, 323-343 |
| With hardware rollback protection every security counter in either area is compared | 443-495 |

The value stored as new counter is the first one in the protected area
(`bootutil_img_security_cnt.c`:67-101). Dependencies are read only from the protected area and only
with more than one image (`loader.c`:300-362); an unprotected one is silently ignored. Of several
encryption records the first with the type of the build is used (`encrypted.c`:579-634).

### Trailer (`bootutil_misc.h`:28-64, `bootutil_public.c`:60-79, 217-284, `docs/design.md`:538-714)

With slot size S and `BOOT_MAX_ALIGN` A (8, 16 or 32 in swap modes), offsets from the start of the slot:

| Field | Offset |
|---|---|
| magic, 16 bytes | S - 16 |
| image_ok | (S - 16 - A) rounded down to a multiple of A |
| copy_done | image_ok - A |
| swap_info | copy_done - A |
| swap_size, u32 | swap_info - A; swap-using-offset: swap_info - 2A |
| unprotected TLV sizes, u32 | swap-using-offset only: swap_info - A |
| 2 encryption keys | below swap_size, 16 or 32 bytes each, rounded up to A. **Plain keys** unless `MCUBOOT_SWAP_SAVE_ENCTLV` (`bootutil_misc.c`:148-156, 328-352; `docs/encrypted_images.md`:132-139) |
| swap status | below that: sectors x states x write size |

- The magic for A = 8 is a fixed 16-byte value. Otherwise it starts with A as u16.
- A flag byte is unset if erased, set if 1, otherwise bad.
- swap_info: low 4 bits type (1 none, 2 test, 3 permanent, 4 revert), high 4 bits image number. Erased or
  above 4 reads as none.
- The value of erased flash is 0xFF on most devices, 0 on some.
- Overwrite-only, direct-xip and RAM-load builds limit the image to the offset of swap_info
  (`bootutil_misc.c`:355-376). Swap builds use a smaller limit that depends on the sectors.
- With swap-using-offset an update image starts at the second sector of the secondary slot
  (`docs/design.md`:289).

### Next boot (`bootutil_public.c`:105-150, evaluated in this order)

| Slot | Magic | image_ok | copy_done | Result |
|---|---|---|---|---|
| secondary, swap-using-offset only | good | unset | set | revert |
| secondary | good | unset | any | test |
| secondary | good | set | any | permanent |
| primary | good | unset | set | revert |

Direct-xip with revert support erases a slot without a good magic, or with copy_done set and image_ok not
set (`loader.c`:2287-2299). An interrupted swap is resumed if the primary magic is good, copy_done is unset and the
secondary magic is not good (`swap_move.c`:339-345, `swap_offset.c`:410-416); its type is then in swap_info.

An application that asks for an update writes type and image number into swap_info of the *secondary* slot, with
copy_done unset (`bootutil_public.c`:556-573). That is not an interrupted swap. A request for a slot without an image is
dropped (`loader.c`:562-596). With `MCUBOOT_BOOTSTRAP` an image can be installed without a request
(`loader.c`:1535-1561).

### Older releases

| Release | Difference |
|---|---|
| before 1.4.0 | No protected area. The header field was padding |
| before 1.5.0 | Record type of one byte plus padding: same bytes if the padding is 0 |
| 1.8.0 | AES flags split into 0x4 and 0x8 |

Read in `image.h` at v1.0.0 to v1.10.0, v2.0.0, v2.1.0, v2.2.0, v2.3.0 and v2.4.0.

## Public API (sketch)

```rust,ignore
pub fn inspect(data: &[u8], context: &Context) -> Result<Report, Error>;
pub fn tlvs<'a>(data: &'a [u8], context: &Context) -> Option<Tlvs<'a>>;

Context::new()
    .with_input(InputKind::{Unknown, Image, Slot})
    .with_slot_size(u32).with_slot_role(SlotRole::{Unknown, Primary, Secondary})
    .with_update_mode(UpdateMode::{Unknown, SwapScratch, SwapMove, SwapOffset, OverwriteOnly, DirectXip, RamLoad})
    .with_max_align(MaxAlign::{A8, A16, A32}).with_status_size(u32)
    .with_erased_value(u8).with_image_offset(u32);

pub struct Report {
    pub content: Content,        // Image, Erased, LegacyV1, BigEndian, Unknown
    pub header: Option<Header>,
    pub signing: Signing,        // Undetermined, Unsigned, HashOnly, SignaturePresent
    pub tlvs: Option<TlvSummary>,
    pub trailer: TrailerStatus,  // NotChecked(reason) or Present(Trailer)
    pub next_boot: NextBoot,     // Undetermined, NoChange, Test, Permanent, Revert
    pub findings: FindingList,
}
```

There is no "is fine" function. `Signing::SignaturePresent` is the best possible answer. It says that a signature record
has a possible place and length, not that it is valid.

## Findings

Severities are this project's judgement, not MCUboot's. **High**: anyone can change the image or a
protected property unnoticed, a key may be readable, or no statement about the signature is
possible. **Medium**: MCUboot v2.5.0 refuses the image in at least one common configuration or ignores a
stated property, the slot is about to change, or part of the input was not analysed. **Low**: unusual, or
weaker than it could be. **Info**: context.

| Code | Severity | Raised when |
|---|---|---|
| `UNSIGNED` | High | Neither signature nor hash |
| `HASH_ONLY` | High | A hash, no signature |
| `SIGNATURE_UNDETERMINED` | High | The records could not be read completely, or no signature record has a possible place and length |
| `TLV_CROSSES_AREAS` | High | A record runs from the protected into the unprotected area |
| `SECURITY_COUNTER_UNPROTECTED` | High | Counter outside the protected area |
| `TRAILER_KEYS_POSSIBLE` | High | The place of the swap keys holds data |
| `LEGACY_MAGIC`, `BIG_ENDIAN_IMAGE`, `UNKNOWN_CONTENT` | Medium | Not analysed |
| `HEADER_SIZE_INVALID`, `SIZE_OVERFLOW`, `IMAGE_EXCEEDS_SLOT`, `IMAGE_OVERLAPS_TRAILER` | Medium | Sizes |
| `TRUNCATED` | Medium | The input ends before the TLV area does |
| `ENCRYPTION_FLAGS_CONFLICT`, `COMPRESSION_FLAGS_CONFLICT`, `NON_BOOTABLE` | Medium | Flags MCUboot refuses |
| `TLV_AREA_MISSING`, `PROTECTED_SIZE_MISMATCH`, `TLV_TOTAL_INVALID`, `TLV_MALFORMED` | Medium | Framing |
| `RECORD_COVERS_ITSELF` | Medium | Hash or signature record in the protected area, which both cover |
| `TLV_LENGTH_UNEXPECTED` | Medium | A known record with a wrong length |
| `TLV_NOT_ON_ALLOW_LIST` | Medium | Unprotected record that the allow list refuses |
| `HASH_MISSING` | Medium | Signature without hash and without a valid SIG_PURE |
| `KEY_ID_MISSING` | Medium | Signature without KEYHASH or PUBKEY before it |
| `PURE_MARKER_INVALID` | Medium | The first SIG_PURE has a wrong length or value |
| `OBSOLETE_SIGNATURE_TYPE` | Medium | ECDSA P-224; MCUboot's own judgement: "not supported anymore" |
| `DEPENDENCY_UNPROTECTED` | Medium | MCUboot ignores it |
| `ENCRYPTED_WITHOUT_KEY`, `KEY_WITHOUT_ENCRYPTED_FLAG` | Medium | Flag and record disagree |
| `TRAILER_MAGIC_BAD`, `TRAILER_ALIGN_MISMATCH`, `TRAILER_FLAG_BAD` | Medium | Trailer damaged or built with another alignment |
| `SWAP_INTERRUPTED` | Medium | Primary slot, swap modes: good magic, swap type set, copy_done unset |
| `REVERT_PENDING` | Medium | See "Next boot" |
| `SECURITY_COUNTER_MISSING`, `SECURITY_COUNTER_ZERO`, `SECURITY_COUNTER_DUPLICATE` | Low | No or weak protection against downgrades |
| `RSA_2048_SIGNATURE` | Low | 112 bits of strength. NIST SP 800-57 part 1 rev. 5, tables 2 and 4: not for new signatures from 2031. MCUboot itself supports it without remark |
| `MULTIPLE_SIGNATURES`, `MULTIPLE_HASHES`, `MULTIPLE_ENCRYPTION_KEYS` | Low | Which one counts depends on the build |
| `COMPRESSION_INCONSISTENT` | Low | Flag without DECOMP_SIZE and DECOMP_SHA, or the reverse |
| `VERSION_ZERO` | Low | 0.0.0; the build number does not count by default |
| `UNKNOWN_FLAGS`, `UNKNOWN_TLVS` | Low | Not known to v2.5.0 |
| `UNCONFIRMED_IMAGE` | Low | Good magic, image_ok unset, header not erased |
| `SWAP_TYPE_INVALID` | Low | swap_info with another type |
| `TRAILING_DATA`, `LEADING_DATA`, `RESIDUAL_DATA` | Low | Data behind or in front of the image, or in a slot without one |
| `INPUT_BEYOND_SLOT`, `INPUT_INCOMPLETE` | Low | Input and slot size disagree |
| `TRAILER_LAYOUT_UNKNOWN` | Low | The flags cannot be located without the alignment |
| `NO_IMAGE`, `ENCRYPTED_NOT_CHECKED`, `PURE_SIGNATURE`, `VENDOR_TLVS`, `PIC_FLAG`, `HEADER_PADDING`, `PERMANENT_UPDATE`, `SLOT_ROLE_UNKNOWN`, `TRAILER_NOT_CHECKED` | Info | Context |

`ENCRYPTED_NOT_CHECKED` exists because `imgtool --clear` sets the flag and leaves the image in plain text
(`image.py`:786).

## Which record counts

| Record | This crate | MCUboot |
|---|---|---|
| Security counter | value of the first in the protected area, only if it has 4 bytes | stored: the same; compared: every one |
| Signature | first type is reported, all are counted | last one by a known key, of the type of the build |
| Hash | first type is reported, all are counted | every one of the type of the build |
| Encryption key | first type is reported, all are counted | first of the type of the build |
| SIG_PURE | first | first |

## Invariants

- No panics, no allocation, no `unsafe`, no recursion.
- The walk follows `tlv.c` of v2.5.0. Its length is bounded by the format: two u16 totals give at most 32765
  records.
- `Signing` is `Undetermined` unless the walk reached the end without error. `SignaturePresent` also needs
  a signature record outside the protected area with a length that fits.
- Nothing prints or returns record contents, except security counter, dependency and decompressed size.
- Every state that cannot be judged has a finding or an explicit unknown value.

## Resource limits (estimates)

One pass over the records and one over the bytes behind the image. `Report` about 1 KiB, mostly the
list of up to 64 findings.

## Error model

`Error::Truncated` if the 32 header bytes are not in the input. Everything else is a finding.

## Dependencies / features

None. Dev: `proptest`. Fuzz: `libfuzzer-sys` in a separate crate. Hash and signature checks are left out:
they would need the public key, one crate per algorithm, and a decision about encrypted images.
`imgtool verify` covers them.

## Licensing rationale

MIT OR Apache-2.0. Constants and layouts are facts from Apache-2.0 sources, cited above; no code was copied.

## Threat model

The input is untrusted. Considered: overflowing sizes, records that hide others by shifting the walk,
wrong areas for security properties, unknown types with a known low byte (0x0110 looks like SHA256 to
`imgtool verify`, not to the bootloader), duplicate records, and damaged trailers. A crafted image can still
carry a well-formed signature record with random contents. This crate cannot tell.

## Synthetic examples

`tests/common/mod.rs` builds images from parts. Signatures and hashes are constant bytes.

## Acceptance cases

1. Unsigned `imgtool` output gives `HASH_ONLY`.
2. Signed image with protected counter gives no finding above Low.
3. The same counter outside the protected area gives `SECURITY_COUNTER_UNPROTECTED`.
4. Cut at every byte: error or `SIGNATURE_UNDETERMINED`, never `SignaturePresent`.
5. A record over the area border gives `TLV_CROSSES_AREAS`.
6. Trailer offsets for A = 8, 16 and 32 match hand-computed values.
7. All rows of the "Next boot" table.
8. No record contents or key bytes in any output. Two slots that differ only in key bytes give the same report, also with
   wrong statements about alignment and mode.
9. An update request in the secondary slot gives no `SWAP_INTERRUPTED`.

## Validation status

NOT_RUN.
