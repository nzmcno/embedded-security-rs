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

## Static review (independent)

- Reviewer: reviewer-03. Date: 2026-12-19. Static reading only; nothing compiled or run. Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `Cargo.toml`, README, docs, THIRD_PARTY_NOTICES; imports, types and integer widths, borrows (`record`'s `if let` / `match` chain, `TopFlows` lifetimes and RPIT captures), `[None; N]` / `[None; K]` Copy requirements, const fns, MSRV 1.81 APIs (`is_some_and`, let-else, `core::net`), feature gating of the bridge, panics on input (no input-derived indexing; `len`/`pos` arithmetic bounded), hand-derived test expectations (TCP handshake counts, reclaim/evict/expiry boundaries, top-K insertion order, IPv4 header checksum 0xF6CB recomputed).
- etherparse 0.21.1 API verified on docs.rs (2026-12-19): `SlicedPacket::{from_ethernet, from_ip}(&'a [u8]) -> Result<SlicedPacket<'a>, SliceError>`; fields `net: Option<NetSlice>`, `transport: Option<TransportSlice>`; `NetSlice::{Ipv4, Ipv6, Arp}` (not `#[non_exhaustive]`; the `_` arm catches `Arp`); `TransportSlice::{Icmpv4, Icmpv6, Igmp, Udp, Tcp}`; `Ipv4Slice::header() -> Ipv4HeaderSlice`, `Ipv6Slice::header() -> Ipv6HeaderSlice`, `payload() -> &IpPayloadSlice` with pub field `ip_number: IpNumber`, `IpNumber(pub u8)`; `Ipv4HeaderSlice::source/destination -> [u8; 4]`, `Ipv6HeaderSlice::source/destination -> [u8; 16]`; `TcpSlice`/`UdpSlice` `source_port/destination_port -> u16`; `TcpSlice::{fin, syn, rst, psh, ack, urg, ece, cwr} -> bool`; etherparse `rust-version = "1.83.0"`, features `default = ["std"]`. All uses in `src/bridge.rs` match; no change needed.
- Fixes: README `TopFlows<K>` size estimate corrected (references are 4 bytes on 32-bit targets: `4 × K + 4`, not `8 × K + 8`).
- Open: (1) behaviour of strict `SlicedPacket::from_ethernet` on truncated IPv4 headers and on unknown EtherType/ARP is assumed (see "Assumptions to confirm"); (2) tests call `.get(..)` directly on `const` arrays and keep the returned borrow (relies on constant promotion of the autoref; expected to compile).

## Follow-up (followup-01)

- Date: 2026-12-19. Validation: **NOT_RUN** (authoring only; nothing compiled or executed).
- `tests/etherparse_bridge.rs` (`raw_ipv4_packet_is_extracted`,
  `truncated_frames_are_malformed_never_panic`): `let frame = IPV4_TCP_SYN;` then `frame.get(..)`,
  so the borrow is of a named local. Resolves open item (2) above. No library change; README
  resource estimates unchanged (`TopFlows<K>` was already corrected by reviewer-03).
