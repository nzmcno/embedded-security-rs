# Design

## Problem

Assess a supplied ESP-IDF NVS partition dump: structure, integrity, namespaces/keys
(types and sizes only) and encryption posture, without disclosing item values.

## Non-goals

No value extraction, no decryption, no writing/repair/compaction, no CSV, no flash
access, no non-4096-byte sectors.

## Evidence of gap (links, date checked)

Checked 2026-12-19 (crates.io API queries `nvs`, `esp nvs`, `nvs partition`,
`esp-idf nvs`, `nvs parser`, `esp32 nvs`; GitHub raw sources read, nothing built).
Negative search results are not proof of absence.

- `esp-nvs` 0.6.3 (https://github.com/lhemala/esp-nvs, MIT OR Apache-2.0): bare-metal
  read/write driver; edition 2024 (> MSRV 1.81), `extern crate alloc`, README documents
  `unsafe` transmutes, opening mutates the partition (blob migration), returns values.
- `esp-nvs-partition-tool` 0.2.3: std (csv/serde/clap), `rust-version = "1.87"`.
- ESP-IDF `nvs_partition_tool` (Apache-2.0, Python): host-only, prints values.
- `esp-idf-svc`: bindings over the C library on live flash.

Full table: `../../specifications/nvs-inspect.md`.

## Public API

- `crc32_le(seed, data)`, `nvs_crc32(data)`, `NVS_CRC_SEED`.
- `parse_partition(&[u8]) -> Result<Partition, Error>`; `Partition::{page_count, page, pages}`.
- `Page::{new, index, header, holds_items, is_erased, entry_state, entries, entry_is_erased}`;
  `PageHeader`, `PageState`, `FormatVersion`, `EntryState`.
- `Entries` yields `EntryRecord::{Empty, Erased, Illegal, Unverified, Withheld, Item}`.
- `Item::{location, namespace, item_type, span, chunk_index, key, key_issue, shape, issue,
  is_consistent, namespace_definition, entries_used}`; `ItemType`, `ValueShape`,
  `HeaderIssue`, `ItemLocation`.
- `KeyName`, `KeyIssue`, `KeyRedaction`, `KeyDisplay`.
- `assess(&Partition, &AuditPolicy, &mut [ItemRef], FnMut(Finding)) -> AuditReport`;
  `AuditPolicy`, `SensitiveKeyRule`, `BUILTIN_SENSITIVE_KEYS`, `EncryptionPosture`.
- `Finding`, `Severity`, `SensitiveCategory`, `AnalysisLimit`, `FindingList<N>`,
  `FindingDisplay`.
- `summarize::<N>(&Partition, max_pages) -> Summary<N>`; `NamespaceSummary`, `TypeCounts`.
- `assess_key_partition(&[u8]) -> Result<KeyPartitionState, Error>`.

## Input/output formats

See the spec's "Format facts". Key points:

- Page: header 32 B (state, seq, version, reserved, CRC over 4..28), bitmap 32 B
  (entry i: byte i/4, shift (i%4)*2; 11 empty, 10 written, 00 erased, 01 illegal),
  126 entries x 32 B.
- Entry: ns, type, span, chunk, CRC (over 0..4 and 8..32), key[16], data[8].
- CRC: `esp_rom_crc32_le` semantics (`!update(!seed, data)`, reflected 0xEDB88320) with
  seed 0xFFFFFFFF, i.e. register init 0, output inverted; host equivalent
  `zlib.crc32(data, 0xFFFFFFFF)`. `crc32_le(0, b"123456789") == 0xCBF43926` validates the
  engine against the published CRC-32/ISO-HDLC check value.

## Invariants

- No public type stores value bytes; only the namespace index of namespace-table entries
  is decoded. Data CRCs are internal; only `data_crc_ok: Option<bool>` is exposed.
- `EntryRecord::Unverified` carries only a location: nothing derived from unverified
  bytes (possibly ciphertext or payload) escapes.
- `EntryRecord::Withheld` carries only a location. It is yielded for every written entry
  claimed by a CRC-valid, inconsistent header; see "Withheld entries".
- Iterator stepping: span for consistent headers, else 1.
- `Page::holds_items` equals the page acceptance rule used by `assess`/`summarize`.
- Findings are emitted in a deterministic order (documented in `tests/assess.rs`).

## Withheld entries

ESP-IDF v6.1.1 erases only the first entry of an item whose header is inconsistent and
goes on to read the next entry as an item header (`nvs_page.cpp` lines 767-774, 847-854,
480-493). That entry may be the broken item's value. Decoding it would show value bytes as
key, type and size if it passes the item CRC.

- **Claim.** A header whose CRC verifies claims `max(span, 1)` entries. For string, legacy
  blob and blob data the span implied by the size field (`ceil(size / 32) + 1`) is used if
  larger, since either field may be the wrong one. The claim is clamped to the page.
- **Withholding.** Written entries inside the claim of an inconsistent header become
  `Withheld`. Empty, erased and illegal entries keep their own records.
- **Extension.** A withheld entry that itself verifies extends the run by its own claim.
  Otherwise the value of a real item that starts inside the run and ends past it would be
  decoded. The bytes are not decoded into an `Item`; their only effect is the run length.
- **Resumption.** Every entry ESP-IDF's walk visits inside the run steps by at most its own
  claim, so the walk also visits the entry where the run ends. Decoding therefore resumes
  at an ESP-IDF item boundary, not in the middle of an item. (On active pages ESP-IDF stops
  at the first unused entry; the crate reads on to the end of the page.)
- **`SpanNotWritten`.** ESP-IDF erases the whole span (lines 785-802, 866-877). The crate
  resumes at the same entry but now reports each entry in between.
- **No silent hiding.** `EntriesWithheld { location, withheld }` follows the finding for the
  inconsistent header. `AuditReport::withheld_entries` and `Summary::withheld_entries` give
  the totals. A run never leaves its page, so it withholds at most 125 entries.

Residual: a header that is lost (CRC failure, or marked erased) claims nothing, because its
span byte cannot be trusted. Its payload entries are then examined as headers and one that
passes the item CRC is decoded. Honouring the span of an unverified header would be a guess
that hides real items after ordinary corruption.

## Deviations from ESP-IDF

- `EmptyEntryNotErased` is deliberately stricter. ESP-IDF v6.1.1 (`nvs_page.cpp` lines
  674-728) does this on `ACTIVE` pages only: from the first empty entry on, it reads the
  first word of each entry, marks the entry erased if that word is not 0xFFFFFFFF, and
  stops at the first one that is. The crate checks every byte of every empty entry on
  active, full and freeing pages. It is an integrity audit, not a mount simulation:
  leftover bytes past the first word, or on a full page, are still unexpected data, and the
  finding is Low severity and carries only a location.
- `UnknownVersion` is emitted before, and independently of, the page state finding.
  `Page::load` returns `ESP_ERR_NVS_NEW_VERSION_FOUND` (lines 70-77) before its state switch
  (lines 79-92), and `PageManager::load` passes the error on (`nvs_pagemanager.cpp` lines
  26-30). As in ESP-IDF, the version is not judged on uninitialized pages (lines 42-66) or
  when the header CRC fails (lines 67-68).

## Resource limits (estimates)

- Entries per page: 126 (bounded loop). Pages: `max_pages` (default 64).
- Cross-item checks: O(n^2) over recorded items; `n <= scratch.len()`. Each blob index
  adds up to 255 (declared chunk count) scans of the recorded items, and sensitive-key
  matching one scan per rule whose key matches. With 6 pages
  (default 24 KiB NVS) `n <= 756`, about 285 k header comparisons.
- `assess` revisits pages a second time only when the partition is plaintext and has
  unverified entries.
- `Summary<N>` about `48 * N` bytes; `FindingList<N>` about `40 * N` bytes; `ItemRef`
  8 bytes.

## Error model

`Error`: `Empty`, `NotPageAligned { len }`, `PageLength { len }`, `TooManyPages`,
`Truncated { needed, available }`. All in-page problems are findings.

## Dependencies and features

None. Dev: `proptest` 1. Fuzz: `libfuzzer-sys` 0.4 (separate crate in `fuzz/`).
No dependency on other packages in this repository; the `nvs_keys` partition flag check
lives in `embedded-sec-partition-inspect`, this crate inspects the partition contents.

## Threat model

- Adversarial input: all offsets checked, spans validated before use, bounded loops,
  no recursion, no panics by construction (`get`, `checked_*`, `saturating_*`).
- Disclosure: no value byte is decoded while the value's header is intact or merely
  inconsistent (see "Withheld entries" for the residual case of a lost header). Key names
  are printable but redactable; sizes may reveal secret lengths (documented).
  `assess_key_partition` reads the 64 key bytes to compute a CRC and returns only a
  classification.
- Misuse: the crate does not decrypt or extract; findings describe posture only.

## Open questions

- Other Wi-Fi driver keys (e.g. PMK caches) exist in some ESP-IDF releases but were not
  verified from public sources on 2026-12-19, so they are not built in.
- Erased-but-not-purged entries may hold stale secrets; a future finding could count
  erased entries whose bytes are not all 0xFF/0x00 (needs care not to expose values).
- Validate against `nvs_partition_gen.py` output and ESP-IDF `nvs_tool.py --integrity-check`
  on generated synthetic partitions.
