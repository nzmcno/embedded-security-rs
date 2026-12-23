# Changelog

## Unreleased

- README: warn that port 0 in a `FlowKey` is a placeholder and must not be used in port-based policy checks. Documentation only.
- Follow-up (followup-01): `tests/etherparse_bridge.rs` copies the `const` frame into a local before calling `.get(..)`, so the kept borrow no longer relies on constant promotion of the autoref. Tests only.

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `FlowKey`/`IpPair`/`TcpFlags`, fixed-capacity `FlowTable<N>` with bidirectional counters, SYN/FIN/RST counters, idle expiry (`poll_expired`), full-table policies with an aggregate `OverflowBucket`, `ProtocolCounters`, allocation-free `top_by_bytes::<K>()`.
- Optional `etherparse` feature: `extract_from_ethernet` / `extract_from_ip` (etherparse 0.21, `default-features = false`).
