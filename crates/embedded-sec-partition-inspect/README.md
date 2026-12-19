# embedded-sec-partition-inspect

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

`no_std` validation of supplied ESP-IDF binary partition tables (the 0xC00-byte table
normally at flash offset 0x8000). `parse_table` applies the ESP-IDF bootloader's
structural rules (entry magic `0x50AA`, single MD5 record `0xEBEB`, `0xFF` end marker)
and returns a borrowed table whose entries decode lazily with typed type/subtype code
points (custom and unknown values preserved). `inspect` reports typed findings:
overlaps, misalignment, partitions beyond the flash size or inside the bootloader /
partition-table region, duplicate or malformed labels, OTA apps without `otadata`,
multiple `otadata`/factory apps, duplicate OTA slots, flag problems and MD5 issues.
For authorized, defensive configuration review of devices and images you are permitted
to inspect.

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
| `md5` | no | `PartitionTable::verify_md5` with RustCrypto `md-5` 0.10 |

Without `md5`, hash `md5_covered_bytes()` yourself (for example with the ESP32 ROM MD5
helper) and call `check_md5_with`, or pass `unchecked_md5_status()`.

## Example

```rust,ignore
use embedded_sec_partition_inspect::{inspect, parse_table, FindingList, InspectPolicy};

let table = parse_table(bytes)?;               // borrowed, no allocation
for e in table.entries() {
    println!("{:?} {} {:?} 0x{:x}+0x{:x}", e.label, e.ptype, e.subtype, e.offset, e.size);
}
let policy = InspectPolicy::new().with_flash_size(8 * 1024 * 1024).with_required_md5(true);
let mut findings = FindingList::<32>::new();
inspect(&table, &policy, table.unchecked_md5_status(), |f| { findings.push(f); });
```

See `examples/inspect_table.rs`.

## Resource use (estimates, not measurements)

- No heap, no recursion. At most 96 slots are read; `inspect` performs at most
  95 x 94 / 2 = 4465 pair comparisons, re-decoding 32-byte entries on the fly.
- `PartitionTable`: ~48 bytes; `PartitionEntry`: ~36 bytes; `FindingList<N>`: ~`16 * N`
  bytes. `verify_md5`: md-5 state ~90 bytes on the stack.

## Limitations and unsupported cases

- Binary format only (no CSV); no table generation; no flash access.
- Signed partition tables (secure boot v1) are not verified.
- App size alignment uses the no-secure-boot rule (4 KiB); secure boot v1 requires
  64 KiB, which is not modelled.
- The reserved region check uses `table_offset + 0x1000` (default 0x9000); it does not
  know the actual bootloader size. `bootloader` and `partition_table` typed entries are
  exempt.
- `nvs_keys` without the encrypted flag is advisory (Info): ESP-IDF encrypts it whenever
  flash encryption is enabled.
- Code points follow ESP-IDF docs and `gen_esp32part.py` (release/v5.3) as of
  2026-12-19; newer subtypes appear as `Unknown` with an Info finding.

## Reused crates vs. new code

- Reused: RustCrypto `md-5` (optional) for the MD5 record.
- New: slot walker, entry decoder and policy checks, written from Espressif's public
  docs and Apache-2.0 sources (facts only). `esp-idf-part` is std-only;
  `esp-partition-table` (no_std) rejects types 0x02/0x03 and unknown subtypes and offers
  no table-level analysis; see `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
