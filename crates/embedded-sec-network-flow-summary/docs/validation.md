# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo doc --no-deps --all-features
cargo run --example summarize
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --features etherparse --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 check --no-default-features     # MSRV without the bridge
cargo +1.83 check --features etherparse     # MSRV with the bridge
```

## Assumptions to confirm

- etherparse 0.21 slicing does not verify TCP/UDP checksums (test fixtures use arbitrary values).
- etherparse 0.21 `SlicedPacket::from_ethernet` returns `Ok` with `net == None` for an unknown EtherType (0x88B5) and `NetSlice::Arp` for ARP.
- `size_of::<FlowRecord>()` ≈ 104 bytes (estimate in README).

## Hardware validation plan

Build for `xtensa-esp32s3-none-elf`, place a `FlowTable<64>` in a `static`, feed
packets from the Wi-Fi/Ethernet receive path of an authorized test network,
measure `.bss` size and worst-case `record` latency at N = 64/256.

## Authored tests

- Unit: `key.rs` (reverse/match/flags), `record.rs` (saturation, direction split, timestamp folding, idle boundaries, protocol buckets), `table.rs` (empty, reverse match, zero capacity, take bounds), `error.rs` (Display).
- Integration `tests/flow_table.rs`: TCP handshake/teardown flags, IPv6, capacity exactly N and N+1, idle reclaim, LRU eviction, poll_expired ordering and boundary, timeout 0, remove/pop, top-K ordering/K=0/K>N/ties, u32::MAX lengths; proptest accounting conservation under both policies; proptest arbitrary timestamps never panic.
- Integration `tests/etherparse_bridge.rs` (feature `etherparse`): IPv4/TCP SYN, raw IP, IPv6/UDP, ARP → NotIp, unknown EtherType → NotIp, every truncation prefix, feeding the table.
