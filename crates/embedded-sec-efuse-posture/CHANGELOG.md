# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- ESP32-S3 BLOCK0 field table (29 rows) from ESP-IDF v6.1.1 `esp_efuse_table.csv`; `WR_DIS`/`RD_DIS` mappings.
- `decode`/`decode_le_bytes` → `Posture`; `assess` → `Findings` with codes `EFP-001`..`EFP-021`; `Display` report.
- Static review (reviewer-25): flash-encryption release mode now also requires `DIS_DOWNLOAD_ICACHE` and `DIS_DOWNLOAD_DCACHE`, matching ESP-IDF v6.1.1 `esp_get_flash_encryption_mode` on ESP32-S3.
