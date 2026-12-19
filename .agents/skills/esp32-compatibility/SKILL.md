---
name: esp32-compatibility
description: Assess and document ESP32-S3 compatibility of a package without hardware; use when classifying targets or writing hardware-related docs and adapters.
---

# ESP32-S3 compatibility

## Inputs
- Package design; Espressif public docs (Rust on ESP Book, esp-hal docs, ESP-IDF API guides, ESP32-S3 datasheet/TRM).

## Procedure
1. Classify: PORTABLE_NO_STD (no ESP types), ESP32_ADAPTER (uses esp-hal/esp-radio APIs), EXTERNAL_HARDWARE (needs a transceiver/reader), HOST_ONLY.
2. Check radio facts: ESP32-S3 has 2.4 GHz 802.11 b/g/n and BLE 5 only. No 5 GHz, Bluetooth Classic, NFC, LF RFID, sub-GHz, LoRa, 802.15.4 (those are on other ESP parts or external chips).
3. For adapters: pin exact esp-hal/esp-radio versions, mark unstable features, document required cargo features, executor (embassy) assumptions, coexistence (Wi-Fi + BLE share the radio), and promiscuous/sniffer API maturity as UNVERIFIED until tested.
4. USB: distinguish USB-OTG from USB-Serial-JTAG; state role (device/host) and power assumptions.
5. Memory: do not assume PSRAM; size tables for internal SRAM and state the estimate.

## Outputs
- README "Target class" and "Compatibility: DESIGNED_NOT_VERIFIED" rows; `docs/validation.md` hardware plan (board, pinout, flash/PSRAM, radio, USB role, power, recovery).

## Stop conditions
- Mark HARDWARE_REQUIRED when a capability needs a physical interface the S3 lacks; do not write fake adapters.
