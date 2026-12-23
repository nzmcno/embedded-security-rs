# embedded-sec-nvs-inspect

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

`no_std`, read-only parser and auditor for **supplied** bytes of an ESP-IDF NVS
(Non-Volatile Storage) partition. It decodes page headers, the 2-bit entry state bitmap
and item headers (namespace, type, span, chunk index, key), verifies the NVS CRC32s,
maps namespaces, accounts blob index/data chunks and summarises key counts per
namespace and type. `assess` reports typed findings: page/entry CRC mismatches, invalid
page states, unknown format versions, span overflows, orphan or missing blob chunks,
duplicate keys, undefined namespace indexes, a plaintext (not NVS-encrypted) partition,
and well-known sensitive keys such as the Wi-Fi driver's `nvs.net80211` / `sta.pswd`.
For authorized, defensive review of devices and images you are permitted to examine.

**Item values are never exposed.** Public types carry type, size and chunk counts only.
The single value decoded is the namespace index stored in namespace-table entries.
Payload CRCs are checked internally and surfaced as a boolean (a CRC of a short secret
would allow offline guessing). Entries whose header CRC fails expose nothing derived
from their bytes. Written entries claimed by a CRC-valid but inconsistent header may
hold that item's value, so they are withheld: `EntryRecord::Withheld` carries only a
location, and `EntriesWithheld` reports how many there were. Key names are metadata and
are printed, but can be sensitive: render findings with
`Finding::display(KeyRedaction::LengthOnly | Hidden)`. See "Limitations" for the one
case the crate cannot recognise (a value whose header is lost).

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (unverified) |

## Features

No Cargo features; no runtime dependencies; no allocation.

## Example

```rust,ignore
use embedded_sec_nvs_inspect::{
    assess, parse_partition, summarize, AuditPolicy, FindingList, ItemRef, KeyRedaction,
};

let partition = parse_partition(bytes)?;            // borrowed; length must be n * 4096
let summary = summarize::<16>(&partition, 64);       // per-namespace key counts and types
for ns in summary.namespaces() {
    // ns.index(), ns.name(), ns.counts().keys(), ns.counts().get(ItemType::Str), ...
}
let mut scratch = [ItemRef::EMPTY; 512];             // bounds cross-item checks
let mut findings = FindingList::<32>::new();
let report = assess(&partition, &AuditPolicy::new(), &mut scratch, |f| { findings.push(f); });
for f in findings.iter() {
    println!("{:?} {}", f.severity(), f.display(KeyRedaction::LengthOnly));
}
// report.posture: Plaintext { .. } | EntriesUnverifiable { .. } | NoValidPages | ...
```

See `examples/inspect_nvs.rs`. For a supplied `nvs_keys` partition,
`assess_key_partition` reports whether key material is readable in plaintext (the keys
are never copied or returned).

## Encryption posture

NVS encryption encrypts each 32-byte entry with XTS-AES; page headers and the state
bitmap stay plaintext. Therefore:

| Observation | Posture | Finding |
|---|---|---|
| Valid headers, at least one entry CRC verifies | `Plaintext` | `PlaintextEntries` (Medium) |
| Valid headers, written entries, none verifies | `EntriesUnverifiable` | `EntriesUnverifiable` (Info): consistent with NVS encryption or corruption |
| No header verifies, data not erased | `NoValidPages` | `NoValidPages` (Info): consistent with a flash-encrypted raw dump, non-NVS data or corruption |
| All pages erased | `Erased` | none |

Random ciphertext passes a 32-bit CRC with probability 2^-32 per entry; one verified
entry is treated as evidence of plaintext.

## Resource use (estimates, not measurements)

- No heap, no recursion. Each page yields at most 126 records.
- `assess`: at most `AuditPolicy::max_pages` pages (default 64 = 256 KiB). Cross-item
  checks are O(n^2) over the `n` items recorded in the caller's scratch (`ItemRef`
  about 8 bytes each), times up to 255 (declared chunk count) per blob index and the
  rule count for sensitive-key matching. Stack use well under 1 KiB plus the closure.
- CRC: bit-wise (no table), about 8 shift steps per byte.
- `Summary<N>`: about `48 * N` bytes. `FindingList<N>`: about `40 * N` bytes.

## Limitations and unsupported cases

- 4096-byte pages only. No decryption, no value decoding, no writing or repair.
- Erased entries (bitmap `0b00`) are not inspected, although ESP-IDF does not purge
  them by default and old values may remain in flash.
- Sensitive-key rules match exact namespace/key names; only Wi-Fi keys verified from
  ESP-IDF v6.1.1 are built in (`sta.pswd`, `ap.passwd`, `sta.ssid`, `ap.ssid`). Presence
  is reported, not the value; the value may be empty.
- Value sizes are shown and may reveal the length of a secret.
- `float`/`double` types (0x24/0x28) were first released in ESP-IDF v6.1. Earlier
  releases do not define them; v6.0.3 and v5.5.7 treat such entries as invalid.
- Values are located through item headers. If a value's header is lost (its CRC fails, or
  it is marked erased while its data entries are not), the crate cannot tell that the
  following entries were its data. It then checks each as a possible header, as ESP-IDF
  does. One that passes the 32-bit item CRC (chance 2^-32 for unrelated data, or crafted
  by whoever wrote the value) is reported as an item, with its bytes as key, type and size.
- `EntriesWithheld` entries take no part in other checks. Findings about undefined
  namespaces or missing blob chunks may follow from them, and a sensitive key among them
  is not reported: treat a partition with this finding as not fully assessed.
- `EmptyEntryNotErased` is stricter than ESP-IDF v6.1.1. The crate checks all 32 bytes of
  every empty entry on every page it reads. ESP-IDF checks `ACTIVE` pages only, reads the
  first 4 bytes per entry, and stops at the first erased one from the first empty entry on.
- `UnknownVersion` is reported for any page whose header CRC verifies, whatever its state,
  because ESP-IDF checks the version first and then refuses to mount the partition.
- Duplicate detection considers active/full pages only (freeing pages are mid-move).
- Findings mirror ESP-IDF v6.1.1 rules as read on 2026-12-19; behaviour of other
  releases may differ.

## Reused crates vs. new code

- Reused: none at runtime.
- New: page/entry/item decoder, CRC (ROM semantics), assessment and summary, written
  from Espressif's public documentation and Apache-2.0 sources (facts only).
  `esp-nvs` 0.6.3 (edition 2024, alloc, `unsafe`, read/write driver) and
  `esp-nvs-partition-tool` 0.2.3 (std, MSRV 1.87) do not fit; see `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
