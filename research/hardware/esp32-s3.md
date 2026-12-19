# ESP32-S3 hardware constraints (design input)

Date: 2026-12-19. Source: Espressif public documentation (ESP32-S3 datasheet, Rust on ESP Book). Not verified on hardware.

- CPU: dual-core Xtensa LX7; bare-metal Rust target `xtensa-esp32s3-none-elf` (esp-rs toolchain via `espup`).
- Radio: 2.4 GHz IEEE 802.11 b/g/n Wi-Fi and Bluetooth LE 5. No 5 GHz, no Bluetooth Classic, no 802.15.4, no NFC/RFID, no sub-GHz/LoRa radio; these require external transceivers.
- USB: USB-OTG (full-speed) and USB-Serial/JTAG are separate peripherals; role and wiring are board specific.
- CAN: TWAI controller needs an external transceiver.
- Memory: internal SRAM only is assumed; PSRAM and flash size are board options and unknown here.
- Wi-Fi promiscuous/sniffer reception and BLE scanning are exposed through esp-radio/esp-wifi (bare metal) or ESP-IDF; maturity and exact APIs are UNVERIFIED for this project and belong to the P2 `radio-observation-adapter` task.
