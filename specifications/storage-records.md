# Specification: storage-records (research decision, no package)

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | REUSE (`sequential-storage`) |
| Target | PORTABLE_NO_STD (reused crate); flash glue is ESP32_ADAPTER (firmware composition) |
| Status | STATIC_REVIEWED (research only) |
| Validation | NOT_RUN |
| Owner | agent-23 |
| Date checked | 2026-12-19 |

## Problem

Audit records (`embedded-sec-audit-records`), findings and evidence manifests are
produced in RAM. A device must be able to keep a bounded history across resets and
power loss without corrupting earlier records and without wearing out one flash
sector. The question for this ticket: does an established `no_std` crate already
provide a power-loss-aware append/FIFO record store over NOR flash, or is a new
record format needed?

## Non-goals

- No new flash file system, no new on-flash record format, no wear-levelling code.
- No encryption at rest (ESP32-S3 flash encryption is a platform feature; out of scope).
- No ESP-specific flash driver in a portable crate.

## Evidence (candidate comparison, checked 2026-12-19)

| Crate | Version | License | no_std | Storage abstraction | Fit |
|---|---|---|---|---|---|
| [sequential-storage](https://crates.io/crates/sequential-storage) ([docs](https://docs.rs/sequential-storage/8.0.2/sequential_storage/), [repo](https://github.com/tweedegolf/sequential-storage)) | 8.0.2 | MIT OR Apache-2.0 | yes: `#![cfg_attr(not(any(test, doctest, feature = "std", fuzzing)), no_std)]` in `src/lib.rs` (crate source inspected) | `embedded_storage_async::nor_flash::NorFlash` (dep `embedded-storage-async = "0.4.1"`) | **Best fit.** `queue::QueueStorage` (FIFO of byte slices) and `map::MapStorage` (key/value). README: item header and data CRC-protected, "power-fail safe", corrupted items ignored, cyclic page use (wear levelling). |
| [ekv](https://crates.io/crates/ekv) ([repo](https://github.com/embassy-rs/ekv)) | 1.0.0 | MIT OR Apache-2.0 | yes (`cfg_attr(not(feature = "std"), no_std)`) | own `ekv::flash::Flash` trait (not `embedded-storage`) | LSM-tree key/value DB. Sizes chosen via Cargo features (`max-key-size-*`, `max-chunk-size-*`). No FIFO/append-log API; would need key scheme for records. |
| [tickv](https://crates.io/crates/tickv) ([repo](https://github.com/tock/tock)) | 2.0.0 | MIT OR Apache-2.0 | yes (`#![no_std]`) | own `FlashController<const S: usize>` trait | Hashed key/value store from Tock. No FIFO. |
| [embedded-storage](https://crates.io/crates/embedded-storage) | 0.3.2 | MIT OR Apache-2.0 | yes | defines `nor_flash::{ReadNorFlash, NorFlash, MultiwriteNorFlash}` | Trait crate only; the contract every option above builds on. |
| [embedded-storage-async](https://crates.io/crates/embedded-storage-async) | 0.4.2 | MIT OR Apache-2.0 | yes | async variants of the same traits | Required by sequential-storage 8. |

sequential-storage 8.0.2 API verified from docs.rs and the crate source:

- `queue::QueueConfig::<S>::try_new(flash_range: Range<u32>) -> Result<Self, QueueConfigError>` (range must be erase-size aligned, at least 1 page; `new` panics on invalid config, so prefer `try_new`).
- `queue::QueueStorage::new(storage: S, config: QueueConfig<S>, cache: C)` with
  `impl<S: NorFlash, C: CacheImpl<()>>`;
  `async fn push(&mut self, data: &[u8], allow_overwrite_old_data: bool) -> Result<(), Error<S::Error>>`,
  `async fn peek<'d>(&mut self, data_buffer: &'d mut [u8]) -> Result<Option<&'d mut [u8]>, Error<S::Error>>`,
  `async fn pop<'d>(...)` (requires `S: MultiwriteNorFlash`),
  `async fn iter(&mut self)`, `async fn space_left(&mut self) -> Result<u32, _>`, `find_max_fit`, `erase_all`.
- `map::MapConfig::try_new` requires at least **2 pages**; `map::MapStorage::{store_item, fetch_item, remove_item (MultiwriteNorFlash, "really slow"), fetch_all_items}`.
- `Error<S>` variants include `Storage { value }`, `FullStorage`, `Corrupted`, `LogicBug`, `BufferTooBig`, `BufferTooSmall(usize)`, `SerializationError`, `ItemTooBig`.
- Item size: length field is `u16`; an item is at most `0xFFFF` bytes or (page size − word-padded header − 2 words of page state), whichever is smaller (docs.rs crate root).
- Caches: `Uncached` (0 B), `CalculatedPageStates` (24 B), `ArrayPageStates` (1 B × pages), `ArrayPagePointers` (8 B × pages), `ArrayKeyPointers` ((sizeof(K)+4) B × keys).
- Toolchain: edition 2024, `rust-version = "1.87"` — newer than this repository's 1.81 floor; acceptable because only firmware composition (not the portable crates here) depends on it.

ESP32-S3 flash path (verified from crate sources, not on hardware):

- `esp-hal` 1.3.0 `flash::Flash` (unstable module) exposes `read(&mut self, offset, &mut [u32])` etc. and `SECTOR_SIZE = 4096`; it does **not** implement `embedded-storage` traits itself.
- [`esp-bootloader-esp-idf`](https://crates.io/crates/esp-bootloader-esp-idf) 0.7.0, feature `embedded-storage`: `partitions::FlashRegion` implements `embedded_storage::nor_flash::{ReadNorFlash, NorFlash, MultiwriteNorFlash}` (embedded-storage 0.3.1) — a partition-bounded region.
- [`embassy-embedded-hal`](https://crates.io/crates/embassy-embedded-hal) 0.6.0 `adapter::BlockingAsync<T>` implements `embedded_storage_async::nor_flash::{NorFlash, ReadNorFlash, MultiwriteNorFlash}` for a blocking `T` (embedded-storage-async 0.4.1).
- `esp-storage` 0.11.0 is described on crates.io as deprecated in favour of `esp_hal::flash` and the partition API of `esp-bootloader-esp-idf`.

Composition (firmware, not a public crate): `FlashRegion` (data partition) → `BlockingAsync` → `QueueStorage`.

## Decision

**REUSE sequential-storage.** It already supplies the power-loss-aware, CRC-protected,
wear-levelled FIFO this ticket asks for, over the standard `embedded-storage` traits.
A new record format would duplicate it. No package is created.

## How audit records / evidence persist through it

1. `embedded-sec-audit-records` already defines a deterministic binary record encoding
   (`binary::encode`, `MAX_FRAME_LEN`, per its specification). The firmware encodes a
   record into a stack buffer and calls `QueueStorage::push(&frame, allow_overwrite)`.
   - `allow_overwrite_old_data = true` → ring semantics (oldest records evicted); record
     the eviction in the audit log's own `dropped` counter on the next boot.
   - `false` → `Error::FullStorage` is surfaced as a finding ("audit storage full").
2. Export: `iter()`/`peek()` into a buffer of at least `MAX_FRAME_LEN`, decode, export
   (e.g. via `embedded-sec-report-export`), then `pop()` (needs `MultiwriteNorFlash`,
   which `FlashRegion` provides).
3. Evidence manifests / configuration (small, keyed) → `MapStorage` with a `u8`/`u16`
   key per manifest slot.
4. Tamper evidence is **not** provided by sequential-storage (CRC detects accidental
   corruption only). Keep the audit-records SHA-256 chain inside each frame.

## Constraints

- Erase granularity: ESP32-S3 SPI flash erase sector is 4096 B (`esp_hal::flash::Flash::SECTOR_SIZE`).
  Queue ≥ 1 page, map ≥ 2 pages; the flash range must be sector aligned.
- Item ≤ min(0xFFFF, page − header − 2 words) → audit frames must stay well under 4 KiB.
- Wear: pages are used cyclically, so erase cycles are spread over the range; endurance
  in cycles is a flash-part property (not verified here). Size the partition from
  (records/day × frame size) / (pages × endurance).
- Cancellation: README states a cancelled future can leave a corrupted state that is
  repaired on the next operation; the item may or may not have been stored. Firmware
  must not wrap `push` in timeouts that drop the future mid-write.
- The in-flash representation is not stable across major versions: pin the major version
  and plan an erase/migration on upgrade.
- MSRV 1.87 (sequential-storage) vs repository floor 1.81.

## Remaining gap (not filled here)

- A thin ESP32 adapter crate is unnecessary: the `FlashRegion` + `BlockingAsync` chain
  exists. What is missing is **hardware validation** (power-cut tests on a real board)
  — HARDWARE_REQUIRED, recorded for the validation phase.

## Threat model notes

Flash contents are readable by anyone with physical access unless flash encryption is
enabled; never persist secrets or raw identifiers without redaction
(`embedded-sec-capture-redaction`). CRC is not an integrity control against an attacker.

## Validation status

NOT_RUN. No dependency resolution, build or hardware test performed. Negative search
results are not proof that no better crate exists.
