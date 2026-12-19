# embedded-sec-firmware-metadata

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Read-only, `no_std` parsing of ESP-IDF application image metadata from supplied bytes:
image header (chip id, flash mode/speed/size, entry point, chip revision range),
bounded segment table (max 16), one-byte checksum, appended SHA-256 "simple hash", and
the `esp_app_desc_t` application descriptor (version, project, IDF version,
`secure_version`). A policy layer (`assess`) reports typed findings such as chip
mismatch, overlapping or out-of-region segments, missing descriptor, anti-rollback
version below policy, checksum or hash mismatch. For authorized, defensive analysis of
images you are permitted to inspect, and for on-device integrity self-checks.

It does **not** verify signatures; a matching checksum/simple hash proves consistency,
not authenticity (see the planned `firmware-verification-adapter`).

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (unverified) |

## Features

| Feature | Default | Effect |
|---|---|---|
| `sha2` | no | `ImageInfo::verify_appended_hash` computes SHA-256 with RustCrypto `sha2` 0.10 |

Without `sha2`, hash the bytes from `ImageInfo::hashed_region()` yourself (for example
with the ESP32-S3 SHA peripheral) and call `check_appended_hash_with`.

## Example

```rust,ignore
use embedded_sec_firmware_metadata::{assess, parse_image, FindingList, ImagePolicy};

let image = parse_image(bytes)?;                       // borrowed, no allocation
println!("{:?}", image.header().chip_id);
if let Ok(desc) = image.app_descriptor() {
    println!("{:?} {:?}", desc.project_name.value(), desc.version.value());
}
let policy = ImagePolicy::esp32s3().with_min_secure_version(2);
let mut findings = FindingList::<16>::new();
assess(&image, &policy, image.unchecked_hash_status(), |f| { findings.push(f); });
```

See `examples/inspect_image.rs` for a complete synthetic example.

## Resource use (estimates, not measurements)

- No heap, no recursion. Parsing is O(input) with at most 16 segment iterations;
  assessment adds at most 120 segment-pair comparisons.
- `ImageInfo`: about 400-450 bytes on a 32-bit target (16 x 16-byte segment records,
  header, descriptor view). `FindingList<N>`: about `N * 16` bytes.
- `verify_appended_hash`: `sha2` state of roughly 110 bytes on the stack.

## Limitations and unsupported cases

- Input must be plaintext image bytes (flash-encrypted images are not decrypted).
- Secure boot signature blocks are not parsed; they appear as trailing bytes.
- Second-stage bootloader descriptors (`esp_bootloader_desc_t`) are not decoded.
- `ESP32S3_LOAD_REGIONS` comes from the SoC address map in ESP-IDF `soc.h`
  (release/v5.3); it is advisory and does not reproduce every bootloader check.
- The mapped-segment alignment check assumes the image starts at a 64 KiB aligned flash
  offset (true for app partitions).
- Field layouts follow ESP-IDF master/v5.3 headers as of 2026-12-19; older images leave
  newer descriptor fields zero.

## Reused crates vs. new code

- Reused: RustCrypto `sha2` (optional) for SHA-256.
- New: header/segment/descriptor decoding and the policy layer, written from Espressif's
  public documentation and Apache-2.0 headers (layout facts only, no code copied).
  Existing Rust crates (`espflash`, `esp-bootloader-esp-idf`) are std-only or
  device/flash bound and expose no read-only parser with findings; see
  `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
