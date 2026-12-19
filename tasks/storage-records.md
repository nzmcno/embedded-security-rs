# Task storage-records

- Capability: storage-records (P2)
- Owner (agent id): agent-23
- Decision: REUSE `sequential-storage` 8.0.2 (MIT OR Apache-2.0, no_std, MSRV 1.87 — above the repo's 1.81; acceptable only in firmware composition, recorded)
- Package path: none (no package created)
- Files authored: `specifications/storage-records.md`
- Tests authored: none (research only)
- Static review findings: verified queue/map API names, config constraints (queue ≥1 page, map ≥2 pages, u16 item length), cache sizes and error variants from crate source; verified ESP flash path `esp-bootloader-esp-idf` 0.7 `FlashRegion` (embedded-storage 0.3 NorFlash + MultiwriteNorFlash) → `embassy-embedded-hal` 0.6 `BlockingAsync` → `embedded-storage-async` 0.4. `esp-hal` 1.3 `flash::Flash` does not implement embedded-storage traits.
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: hardware power-cut test of the FlashRegion → BlockingAsync → QueueStorage chain on an ESP32-S3 board; check MSRV/toolchain combination.
