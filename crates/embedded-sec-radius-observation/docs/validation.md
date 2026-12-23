# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo fmt --check
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo run --example audit_packet
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cd fuzz && cargo +nightly fuzz run assess_packet -- -max_total_time=300
```

`proptest` 1.12.0 declares `rust-version = 1.88`, so running the tests needs a newer toolchain than the library's floor
of 1.81, or an older `proptest` in the lock file.

## Comparison with real implementations

Not done. With authorization, record the traffic of a local test client and server in a container, with and without
Message-Authenticator, and compare the attribute lists. Do not commit captures.

## Hardware validation plan

Pure computation, no peripherals. On ESP32-S3 measure the flash size, `size_of::<Summary>()`, `size_of::<Finding>()`,
the stack use of `assess`, and its time for a typical packet and for one of 4096 bytes with attributes of length 2.

## Authored tests

- `src/`: packet types; framing iterator; exposure; realm and name forms; assigned types; tallies; severities, bases and
  texts.
- `tests/framing.rs`: header and length limits (19/20, 4096/4097, 65535), attribute lengths (0, 1, 2, 255), trailing
  bytes, truncation at every byte.
- `tests/rfc_packets.rs`: example packets of RFC 2865 and RFC 5997 with their attributes and findings.
- `tests/message_authenticator.rs`: presence, position, number, length, hidden in another attribute; Proxy-State; EAP;
  Status-Server; CoA; all transports.
- `tests/attributes.rs`: methods, Microsoft types, keys, misplaced and repeated attributes, examples of RFC 6929,
  fragments, unknown types and vendors.
- `tests/privacy.rs`: identity forms; no value in any output; the documented limit with a damaged length.
- `tests/context.rs`: direction, ports, all 256 packet types.
- `tests/properties.rs`: no panics; framing round trip; no plain response without the attribute passes in silence;
  password bytes have no influence; cut packets.
- `fuzz/fuzz_targets/assess_packet.rs`: framing and assessment in all contexts.
