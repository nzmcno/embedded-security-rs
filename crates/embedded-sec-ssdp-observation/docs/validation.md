# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example observe
cd fuzz && cargo +nightly fuzz run parse_validate_observe -- -max_total_time=600
```

## Hardware validation plan

- Measure `size_of::<SsdpMessage<'_, 32>>()`, `size_of::<DeviceInventory<16>>()`
  and stack use of `validate` on ESP32-S3.
- Receive-only socket bound to 239.255.255.250:1900 on an isolated lab network
  with synthetic advertisers; confirm no transmission.

## Authored tests

- `src/message.rs`: NOTIFY/M-SEARCH/response parsing, bare LF, missing final
  line, start-line errors, header errors, obs-fold, line-length / header-count /
  message-length boundaries, body counting, duplicates, redacted Debug.
- `src/fields.rs`: decimal boundaries (0, u32::MAX, overflow, 11 digits),
  `max-age` variants, NTS, USN forms and type matching, UUID text, LOCATION
  parsing (schemes, userinfo, ports 0/65535/65536, IPv6, zone id, whitespace),
  strict IPv4, address classes at range edges, SERVER token, multicast HOST.
- `src/validate.rs`: Display, MX 0/1/5/6/x, severity aggregation, BOOTID and
  CONFIGID boundaries.
- `src/inventory.rs`: bounded copies, saturating expiry.
- `tests/ssdp.rs`: valid fixtures, missing headers per type, UDA 1.1 policy,
  MAN, max-age bounds, LOCATION checks and length boundary, USN checks,
  duplicates, start-line findings, NTS/HOST, inventory alive/refresh/reboot/
  byebye/update/expiry/capacity/rejections, typed parse errors, redaction,
  proptest never-panic.
- `fuzz/fuzz_targets/parse_validate_observe.rs`.
