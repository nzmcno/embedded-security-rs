# embedded-sec-secure-boot-block

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Read-only, heap-free, dependency-free parser for the **ESP32-S3 RSA Secure Boot v2
signature block** (1216 bytes) and the 4 KiB signature sector that holds up to three
blocks. It lets an authorised assessor inventory a supplied firmware image or flash dump:
which slots are erased / well-formed / corrupted, which image digest and public key each
block claims, and (feature `sha2`) which slot matches a key digest read from eFuse.

**It does not verify signatures.** A parsed `SignatureBlock` only means the magic byte,
version and CRC are correct — trivially forgeable. Authenticity is established by the chip
ROM at boot or by RSA-PSS verification with an established crate (see below).

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD (parses bytes; names no ESP type) |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| Dependencies | none by default; `sha2` 0.10 optional |
| MSRV | 1.81 (edition 2021) |

## Features

| Feature | Default | Effect |
|---|---|---|
| `sha2` | no | `SignatureBlock::key_digest()` and `SignatureSector::find_key_digest()` via RustCrypto `sha2` 0.10 (`default-features = false`) |
| `alloc` | no | no API change (template parity) |
| `std` | no | implies `alloc`; no API change |

## Example

```rust,ignore
use embedded_sec_secure_boot_block::{SignatureSector, Slot};

// `sig` starts at the signature sector (after the padded image content).
let sector = SignatureSector::parse(sig)?;            // needs >= 3648 bytes
for (i, slot) in sector.slots().iter().enumerate() {
    match slot {
        Slot::Valid(b) => {
            let claimed = b.image_digest();             // compare with your own SHA-256 of the image
            let e = b.rsa_exponent();
            // feature "sha2": b.key_digest() vs. eFuse key digest
        }
        Slot::Erased => {}                              // all 0xFF
        Slot::Invalid(err) => { /* BadMagic / UnsupportedVersion / CrcMismatch */ }
        _ => {}                                         // `Slot` is #[non_exhaustive]
    }
}
```

See `examples/inspect_sector.rs`.

## Format (verified from Espressif public sources on 2026-12-19)

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | magic `0xE7` |
| 1 | 1 | version `0x02` (RSA); other values, including `0x03` (believed to be ECDSA on other chips; unverified), rejected as unsupported |
| 2 | 2 | reserved, should be 0 |
| 4 | 32 | SHA-256 image digest |
| 36 | 384 | RSA modulus |
| 420 | 4 | RSA exponent (u32 LE) |
| 424 | 384 | precalculated R⁻¹ |
| 808 | 4 | precalculated M′ (u32 LE) |
| 812 | 384 | RSA-PSS signature (SHA-256, MGF1, 32-byte salt) |
| 1196 | 4 | CRC-32/ISO-HDLC of bytes 0..1196 (u32 LE) |
| 1200 | 16 | zero padding |

Blocks sit at sector offsets 0, 1216 and 2432; the rest of the 4096-byte sector is padding
(erased `0xFF`). The eFuse key digest is SHA-256 over bytes 36..812.

## Resource use (estimates, not measurements)

- `SignatureBlock`: 11 references (~44 bytes on 32-bit targets); `SignatureSector`: one slice.
- CRC: bitwise, table-free (no 1 KiB table in flash); 1196 × 8 iterations per block.
- No heap, no recursion. With `sha2`: SHA-256 state on the stack (~100–200 bytes, estimate).

## Limitations and unsupported cases

- RSA Secure Boot v2 only. ECDSA v2 blocks (version 3), Secure Boot v1 and flash
  encryption are not handled.
- Locating the signature sector inside an image (it follows the content padded to the
  flash MMU page size, 64 KiB by default for apps) is the caller's job; parsing the ESP
  image header is out of scope (`firmware-metadata`).
- Modulus, R⁻¹ and signature bytes are exposed raw; their word order (as consumed by the
  ROM / RSA peripheral, little-endian per `espsign`) is not interpreted.
- `image_digest_matches` uses a plain comparison (digests are public).

## Reused crates vs. new code

- New: block/sector parsing and the 20-line CRC-32 (non-cryptographic; avoids `crc` 3.4,
  whose MSRV 1.83 exceeds 1.81).
- Reused (optional): RustCrypto `sha2` 0.10 for the key digest.
- For **verification**, use an established crate rather than this one: `espsign` 0.1.0
  (MIT OR Apache-2.0; `no_std` + `alloc`, RustCrypto `rsa`) verifies Secure Boot v2 RSA
  blocks; it needs a heap and async I/O and reads only the first slot, which is why this
  heap-free inventory parser exists alongside it.

## License

Licensed under either of MIT or Apache-2.0 at your option.
