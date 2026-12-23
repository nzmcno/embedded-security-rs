# reviewer-49: embedded-sec-mcuboot-inspect

Date: 2026-12-23. Independent static review by reading. **Nothing was compiled, run or tested.**

Read: the whole crate, `specifications/mcuboot-inspect.md`, and the relevant sources of MCUboot v2.5.0: bootutil,
`imgtool`, its documents and the Espressif configuration (facts only).

## Definite errors, fixed

| Place | Error | Fix |
|---|---|---|
| `src/inspect.rs`, `report_trailer_fields` | `SWAP_INTERRUPTED` (Medium) for a normal update request: `boot_set_next` writes the swap type into the secondary slot (`bootutil_public.c`:556-573) | Only for a stated primary slot |
| `src/trailer.rs`, `read` | The stated alignment located the fields even if a valid magic had another one. Key bytes could appear in `Flag::Bad(u8)`, `SwapType::Unknown(u8)`, `swap_image`. Keys are written before the magic, so an erased magic does not exclude them | Alignment of the magic first; no payload in both variants; without a good magic a flag needs erased padding |
| `src/trailer.rs`, `swap_size` | With mode `SwapOffset` stated for a scratch or move device, 4 key bytes were shown as swap size | Good magic, at most the slot size, erased padding |
| `src/finding.rs`, `TlvAreaMissing` | Two bytes from any place after a damaged size | Field removed |
| `src/summary.rs`, `signing` | `SignaturePresent` for a signature in the protected area (it would have to cover itself), over the border, or with an impossible length. The first case had no finding | `Undetermined`; new finding `RECORD_COVERS_ITSELF` (Medium) |
| `src/inspect.rs`, `next_boot` | `Test` or `Permanent` for a slot without an image; MCUboot drops the request (`loader.c`:562-596). `UNCONFIRMED_IMAGE` without an image | `Undetermined`; finding not raised |
| `src/trailer.rs`, `next_boot` | `NoChange` for a bad magic although builds without swap may use other alignments; also for unknown content such as cipher text | `Undetermined` outside swap modes and for unknown content |
| `src/finding.rs`, `RevertPending` | "removes this image" is wrong for the secondary slot with swap using offset | New wording |

Also: a wrong comment in `report_keys`, the bound of the finding list (62 of 64), README, specification, design,
changelog, robustness test and fuzz target. Tests exist for all rows except the removed field and the wording.

## Normal images

| Input | Findings |
|---|---|
| Signed file | `SECURITY_COUNTER_MISSING` (Low) without `-s`; `RSA_2048_SIGNATURE` (Low) for that type |
| Encrypted | also `ENCRYPTED_NOT_CHECKED` (Info) |
| `--pad` | also `UNCONFIRMED_IMAGE` (Low) |
| `--confirm` | also `PERMANENT_UPDATE` (Info) in the secondary slot, nothing more in the primary |
| Primary after a swap | `TRAILING_DATA` (Low) without `with_status_size`; `REVERT_PENDING` (Medium) until confirmed, which is true |
| Espressif guide, first example | `HASH_ONLY` (High, justified), `SECURITY_COUNTER_MISSING`, `VERSION_ZERO` (Low) |
| Raw dump with flash encryption | `UNKNOWN_CONTENT`, `TRAILER_MAGIC_BAD` (Medium) |

Missing statements add `TRAILER_NOT_CHECKED`, `SLOT_ROLE_UNKNOWN` or `TRAILER_LAYOUT_UNKNOWN`. No other alarm was found.

## Open

1. Swap using scratch: a swap can be under way while the primary magic is erased (`swap_scratch.c`:426-457). The crate
   says `NoChange` without a finding. Documented.
2. `UNKNOWN_CONTENT` shows 4 bytes at the stated image offset, and a crafted record can lie over the trailer. Both can
   show key bytes. Documented in README. Removing the value, or refusing such places, is a decision for the owner.
3. Overwrite-only, primary slot: `next_boot` stays `Undetermined`; a definite answer may be possible.
4. An image signed only with ECDSA P-224 counts as `SignaturePresent`, though no build of v2.5.0 checks it.
5. Not checked: real images and dumps, output of `imgtool`, Zephyr `Kconfig`, vendor decompression code.

## Compile confidence

High. This is an estimate from reading, not a compilation result.
