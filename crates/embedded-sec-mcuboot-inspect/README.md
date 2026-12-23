# embedded-sec-mcuboot-inspect

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

`no_std` inspector for **supplied** MCUboot images and slot dumps. MCUboot is a bootloader for
microcontrollers, used by Zephyr and available for ESP32 chips. This crate describes the header, the TLV
records and the slot trailer, and reports what weakens the update protection. For authorized, defensive review of
images and devices you are permitted to examine.

> **It does not verify signatures or hashes.** `SignaturePresent` means that a signature record exists.
> Its contents may be random, or made with a key your bootloader does not know. Check it with
> `imgtool verify --key <public key> <image>`.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (unverified) |

## Features

None. No runtime dependencies, no allocation.

## Example: image file before a release

```rust,ignore
use embedded_sec_mcuboot_inspect::{inspect, Context, InputKind, Severity, Signing};

// Output of `imgtool sign` without --pad and --confirm. Use InputKind::Slot with them.
let context = Context::new().with_input(InputKind::Image).with_slot_size(0x10_0000);
let report = inspect(image_file, &context)?;

let stop = report.signing != Signing::SignaturePresent
    || report.findings.max_severity() >= Some(Severity::Medium);
for finding in &report.findings {
    println!("[{:?}] {finding}", finding.severity());
}
```

`stop == false` is not a release approval. It says that this crate found no structural reason
against it. `imgtool verify` and a test on the device remain necessary.

## Example: dump of a slot

```rust,ignore
let context = Context::new()
    .with_input(InputKind::Slot)
    .with_slot_role(SlotRole::Primary)
    .with_update_mode(UpdateMode::SwapScratch)
    .with_max_align(MaxAlign::A8);
let report = inspect(slot_dump, &context)?;
report.trailer;    // magic, image_ok, copy_done, swap information
report.next_boot;  // Undetermined | NoChange | Test | Permanent | Revert
```

What you do not state stays unknown and is reported:

| Statement | Without it |
|---|---|
| `with_input` | The trailer is read only if the input ends with a trailer magic or has the stated slot size |
| `with_slot_role` | `next_boot` is `Undetermined` in swap and overwrite modes |
| `with_update_mode` | Read like swap using scratch or move; the swap size is not shown |
| `with_max_align` | Taken from the magic. Without a valid magic, the flags cannot be located. For an image file, the overlap with the trailer is checked only with this value and `with_slot_size` |
| `with_status_size` | Swap status bytes appear as `TRAILING_DATA`. Normal after a swap |
| `with_image_offset` | 0. With swap using offset, an update in the secondary slot starts at the second sector; an old image left by a swap starts at 0. The wrong value shows the other one or `NO_IMAGE` |
| `with_erased_value` | 0xFF |

`tlvs` lists type, area, offset and length of every record. See `examples/inspect_mcuboot.rs`.

## Findings

Codes are stable. `../../specifications/mcuboot-inspect.md` explains each one. **The severities are this
project's own judgement**, not MCUboot's.

| Severity | Codes |
|---|---|
| High | `UNSIGNED`, `HASH_ONLY`, `SIGNATURE_UNDETERMINED`, `TLV_CROSSES_AREAS`, `SECURITY_COUNTER_UNPROTECTED`, `TRAILER_KEYS_POSSIBLE` |
| Medium | `LEGACY_MAGIC`, `BIG_ENDIAN_IMAGE`, `UNKNOWN_CONTENT`, `HEADER_SIZE_INVALID`, `SIZE_OVERFLOW`, `IMAGE_EXCEEDS_SLOT`, `TRUNCATED`, `IMAGE_OVERLAPS_TRAILER`, `ENCRYPTION_FLAGS_CONFLICT`, `COMPRESSION_FLAGS_CONFLICT`, `NON_BOOTABLE`, `TLV_AREA_MISSING`, `PROTECTED_SIZE_MISMATCH`, `TLV_TOTAL_INVALID`, `TLV_MALFORMED`, `TLV_LENGTH_UNEXPECTED`, `TLV_NOT_ON_ALLOW_LIST`, `HASH_MISSING`, `KEY_ID_MISSING`, `PURE_MARKER_INVALID`, `OBSOLETE_SIGNATURE_TYPE`, `DEPENDENCY_UNPROTECTED`, `ENCRYPTED_WITHOUT_KEY`, `KEY_WITHOUT_ENCRYPTED_FLAG`, `TRAILER_MAGIC_BAD`, `TRAILER_ALIGN_MISMATCH`, `TRAILER_FLAG_BAD`, `SWAP_INTERRUPTED`, `REVERT_PENDING` |
| Low | `INPUT_BEYOND_SLOT`, `INPUT_INCOMPLETE`, `UNKNOWN_FLAGS`, `VERSION_ZERO`, `UNKNOWN_TLVS`, `RSA_2048_SIGNATURE`, `MULTIPLE_SIGNATURES`, `MULTIPLE_HASHES`, `SECURITY_COUNTER_MISSING`, `SECURITY_COUNTER_ZERO`, `SECURITY_COUNTER_DUPLICATE`, `MULTIPLE_ENCRYPTION_KEYS`, `COMPRESSION_INCONSISTENT`, `TRAILER_LAYOUT_UNKNOWN`, `SWAP_TYPE_INVALID`, `UNCONFIRMED_IMAGE`, `TRAILING_DATA`, `LEADING_DATA`, `RESIDUAL_DATA` |
| Info | `NO_IMAGE`, `PIC_FLAG`, `HEADER_PADDING`, `VENDOR_TLVS`, `PURE_SIGNATURE`, `ENCRYPTED_NOT_CHECKED`, `TRAILER_NOT_CHECKED`, `PERMANENT_UPDATE`, `SLOT_ROLE_UNKNOWN` |

- `HASH_ONLY` is what `imgtool sign` produces without `--key`. The first signing example in MCUboot's
  Espressif guide is of this kind; the guide says so below the example.
- `SECURITY_COUNTER_MISSING` matters if the bootloader uses counters. Add one with `imgtool sign -s`.
- `ECDSA` does not say whether the curve is P-256 or P-384. The record has no such field.
- `RSA_2048_SIGNATURE`: NIST SP 800-57 part 1 rev. 5 ends new signatures with 112 bits of strength after 2030. A
  draft, NIST IR 8547, softens this to "deprecated". MCUboot supports the type without remark.

## Differences to the bootloader

The record walk follows `tlv.c` of MCUboot v2.5.0. Remaining differences:

- A bootloader knows its build options: signature and hash type, keys, allow list, rollback protection,
  number of images. This crate does not, so it reports what some builds refuse and gives no verdict.
- Releases before v2.5.0 (checked: v2.1.0 and v2.4.0) do not check that a record fits into the area. They can read on
  where this crate stops with `TLV_MALFORMED`.
- MCUboot accepts a record that crosses the area border in its main check, but not when it looks for
  protected records. Here it is listed as protected, reported, and its counter or dependency is not used.
- The space for an image in swap modes depends on the sectors. `IMAGE_OVERLAPS_TRAILER` uses the last
  possible start of the trailer. An image without this finding can still be too large.
- Lengths are checked for more types than MCUboot checks, for example a key hash of 32, 48 or 64 bytes.
- Alignments other than 8, 16 and 32 give `TRAILER_MAGIC_BAD`. Builds without swap could use others.
- `NextBoot` covers one slot. A request in the secondary slot has priority over the primary slot, a
  failing check of the new image cancels the update, and boot hooks can change everything.
- The scratch area can hold the state of an interrupted swap. It is not examined.

## What is exposed

- The report holds header fields, sizes, offsets, counts, the security counter and trailer flags.
- Record contents are not returned or printed, except security counter, dependency, decompressed size and the
  one-byte marker for pure signatures.
- In a damaged or crafted file these fields can hold bytes from another place: up to 12 bytes per record.
  The same holds for the header, and for the first 4 bytes of an unknown input.
- `TRAILER_KEYS_POSSIBLE` says only that there is data in the place of the keys.

**Treat a slot dump as secret.** During a swap of encrypted images MCUboot stores their keys in the trailer,
in plain text unless built with `MCUBOOT_SWAP_SAVE_ENCTLV`.

## Resource use (estimates, not measurements)

- `Report` about 1 KiB, mostly the list of up to 64 findings.
- One pass over the records, at most 32765 because of the 16-bit sizes, and one over the bytes around the image.
- No heap, no recursion.

## Limitations and unsupported cases

- Images for big-endian targets and images with the magic from before MCUboot 1.0 are recognised, not analysed.
- A raw dump of a chip with flash encryption is cipher text and appears as `UNKNOWN_CONTENT`.
- `TRAILER_KEYS_POSSIBLE` is a heuristic: 8 bytes in the key area that are neither erased nor 1 to 3. Remains of
  an older image raise it too. With `MCUBOOT_SWAP_SAVE_ENCTLV` the data there is the wrapped key.
- `NON_BOOTABLE`, `REVERT_PENDING` and `HASH_ONLY` can be intended, for example during development.
- Whether an encrypted or compressed image really is, is not checked.
- ESP-IDF's own image format is not MCUboot's. See `embedded-sec-firmware-metadata`.

## Reused crates vs. new code

- Reused: nothing at run time.
- New: header, TLV and trailer decoding, findings. Written from MCUboot's public Apache-2.0 sources (facts
  only). `mcuboot-meta` and others were examined; see `../../specifications/mcuboot-inspect.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
