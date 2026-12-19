# Report agent-05

Date: 2026-12-19. Phase: authoring only. Nothing was compiled, tested or executed
(no cargo/rustc). Validation: NOT_RUN for all packages.

## Capabilities

| Capability | Decision | Package | Status |
|---|---|---|---|
| network-flow-summary | CREATE + WRAP (optional etherparse 0.21 bridge) | `crates/embedded-sec-network-flow-summary/` | STATIC_REVIEWED |
| network-baseline | CREATE | `crates/embedded-sec-network-baseline/` | STATIC_REVIEWED |
| arp-observation | CREATE | `crates/embedded-sec-arp-observation/` | STATIC_REVIEWED |

Specifications: `specifications/{network-flow-summary,network-baseline,arp-observation}.md`.
Tasks: `tasks/{network-flow-summary,network-baseline,arp-observation}.md`.

## Research summary (evidence in the specs)

- etherparse 0.21.1 (MIT OR Apache-2.0): crate root is `#![no_std]` unconditionally at tag
  v0.21.1; `default = ["std"]`, so `default-features = false` is used. `rust-version = 1.83.0`.
  Verified API on docs.rs 0.21.1: `SlicedPacket::{from_ethernet, from_ip}` and public fields
  `net`/`transport`; `NetSlice::{Ipv4, Ipv6, Arp}`; `TransportSlice::{Icmpv4, Icmpv6, Igmp, Udp, Tcp}`;
  `Ipv4Slice::{header, payload}`; `Ipv6Slice::{header, payload}`; `Ipv4HeaderSlice::source/destination -> [u8; 4]`;
  `Ipv6HeaderSlice::source/destination -> [u8; 16]`; `IpPayloadSlice { ip_number: IpNumber, .. }`;
  `IpNumber(pub u8)`; `TcpSlice::{source_port, destination_port, fin, syn, rst, psh, ack, urg, ece, cwr}`;
  `UdpSlice::{source_port, destination_port}`.
- flowscope 0.26.0: host-side tracker (lru/ahash/crossbeam-queue, MSRV 1.97), not a fixed-capacity no_std table.
- ARP: etherparse `ArpPacketSlice`, smoltcp 0.14 `wire::arp`, packet-dissector-arp, net-wire exist as parsers
  only (MSRV ≥ 1.83); no analysis layer. Offensive ARP crates exist and were ignored.
- Baseline: no allowlist-deviation crate found. Negative results are not proof of absence.

## Static self-review findings (fixed)

1. `arp-observation/src/monitor.rs`: `index.and_then(|i| self.bindings.get_mut(i))` and the same
   pattern for `pending` would likely fail borrow checking ("captured variable cannot escape
   closure body"); replaced with explicit `if let Some(index)` + `get_mut`.
2. `arp-observation/src/packet.rs` `to_bytes`: initial `let mut out = [0; 28]` was overwritten
   before being read (unused-assignment warning); now returns the array literal directly.
3. `arp-observation/src/mac.rs`: added parentheses around `(octet & mask) != 0` for clarity
   (precedence was already correct).
4. `network-flow-summary/Cargo.toml`: removed a redundant `[[example]]` table.
5. `network-flow-summary/src/top.rs`: used `K.checked_sub(1)` instead of `K - 1` so `K = 0`
   cannot underflow even in monomorphised code.
6. Struct-update syntax (`..ArpMonitorConfig::DEFAULT`) is used from tests/fuzz, so the config
   structs are intentionally *not* `#[non_exhaustive]`.

7. `network-flow-summary/src/lib.rs`: crate docs no longer intra-link the feature-gated bridge functions (would be broken links when `etherparse` is off).

Checked during review: all `unwrap`/`expect` are in tests only; no input-derived indexing or
slicing in library code (fixed-size `first_chunk`/`split_first_chunk` arrays with constant
indices, `get`/`get_mut` elsewhere); saturating counters; every loop bounded by N/R/D/H/K or
input length; no recursion; `#![no_std]`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`
in each crate; all public items documented; MSRV-sensitive APIs used: `first_chunk` /
`split_first_chunk` (1.77), `core::net` (1.77), `core::error::Error` (1.81), let-else (1.65),
`Option::is_some_and` (1.70); no let-chains, no `is_none_or`.

## Unresolved issues / assumptions

- The `etherparse` feature raises the effective MSRV to 1.83 (etherparse 0.21 requirement).
- Bridge tests assume etherparse slicing does not verify TCP/UDP checksums and returns
  `net == None` for an unknown EtherType; marked in `docs/validation.md`.
- `const fn` builder methods with `mut self` field assignment (baseline) are assumed to compile
  at 1.81 (no `&mut` in const context).
- RAM figures in READMEs are estimates, not measured.
- Linear O(N) lookups: intended for small tables.
- ARP: with `R = 0` and `track_requests = true`, every non-gratuitous reply is reported as
  unsolicited (documented by the eviction note; callers should use R ≥ 1).
- ARP: `InconsistentMapping` has no per-IP suppression (flapping reports every change); a dedup
  layer may be added later.
- libfuzzer-sys license recorded from crates.io metadata, not inspected at the exact version.
