# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example inventory
cd fuzz && cargo +nightly fuzz run parse_and_observe -- -max_total_time=600
```

## Hardware validation plan

- Measure `size_of::<Inventory<16>>()` and stack use of `observe` on ESP32-S3.
- Feed recorded *synthetic* announcements over the Wi-Fi station interface
  (receive-only socket bound to 224.0.0.251:5353) on an isolated lab network.
- Confirm no allocation (`--no-default-features`, no global allocator).

## Authored tests

- `src/name.rs`: pointer following, self/forward/own-run and mutual-loop pointers, 16 vs 17 jumps,
  255 vs 256 octet names, reserved label types, truncation, escaping, redaction,
  `NameBuf` capacity.
- `src/message.rs`: hand-encoded compressed PTR response, every truncation,
  RDATA overrun, header flags, type round trip, huge counts.
- `src/txt.rs`: RFC 6763 §6 key/value rules, malformed TXT, key validity,
  redacted Debug, FNV-1a known answers.
- `src/inventory.rs`: local-scope rules, PTR owner classification, service-type
  derivation, bounded addresses, saturating expiry.
- `src/policy.rs`, `src/finding.rs`, `src/error.rs`: builders, watchlist, Display.
- `tests/inventory.rs`: full announcement, record order, expiry, goodbye with and
  without grace, re-announcement, conflicting SRV, target change, watchlist,
  malformed TXT, non-local names, oversize threshold, opcode/rcode, queries,
  capacity exhaustion and reuse, enumeration, subtypes, over-capacity names,
  address goodbye, redaction.
- `tests/parse.rs`: sections and bits, TXT, unknown type, bad fixed lengths,
  trailing bytes, compression loop, oversized message; proptest never-panic.
- `fuzz/fuzz_targets/parse_and_observe.rs`.

## Static review (independent)

- Reviewer: reviewer-21. Date: 2026-12-19. Method: reading only; nothing was
  compiled, run or tested.
- Checked: every file in `src/`, `tests/` (incl. `tests/common`),
  `examples/`, `fuzz/`, `Cargo.toml`, README, docs, THIRD_PARTY_NOTICES.
  Looked for compile errors at MSRV 1.81, panics on input, API standards and
  test intent. The three risks the author flagged were checked specifically:
  the `&mut dyn FnMut(Finding)` sink is reborrowed implicitly at each helper
  call; the table scans after `if let Some(e) = self.entry_mut(..)` /
  `self.types.get_mut(..)` compile under NLL because no borrow escapes the
  function (disjoint-field captures in 2021 closures cover the
  `self.types` / `self.stats` case); slice-vs-array assertions
  (`&[u8] == &[u8; N]`, `&[HostAddress] == &[HostAddress; 1]`) rely on the
  `PartialEq<&B> for &A` and `[T]: PartialEq<[U; N]>` impls that exist in core.
- Compression rule (`target < run_start`): every RFC 1035 §4.1.4 pointer to
  a prior name lands before the start of the run that contains it, because
  a target inside `[run_start, pointer)` re-enters the run being read
  (an endless loop) unless it points into label bytes, which is not a prior
  name. So the rule rejects only loops, pointers into label bodies and
  forward pointers (RFC 1035 says pointers refer to a prior occurrence). Loop freedom: `run_start` strictly decreases on every jump, and
  within a run the position only advances; `MAX_POINTER_JUMPS` adds a work cap.
- Checked RFC 6762 points: QU = top bit of QCLASS, cache-flush = top bit of
  RRCLASS, goodbye TTL 0 with 1 s grace, §17 size limit, §18.14 SRV
  compression; RFC 6763 §6 TXT rules (single zero octet = empty TXT, keys
  printable ASCII without `=`, first occurrence wins, `=`-leading strings
  ignored). Traced all name/message/TXT unit tests and every integration test
  in `tests/parse.rs` and `tests/inventory.rs` by hand (byte offsets of the
  hand-encoded PTR response and the example datagram, FNV-1a("a"),
  255/256-octet names, 16/17 pointer jumps, expiry and goodbye times,
  finding order).
- Fix (docs only): RFC 6762 §17's 9000-octet limit includes the IP and UDP
  headers; `MDNS_MAX_MESSAGE_LEN` and `FindingKind::OversizedMessage` docs now
  say the payload-only comparison is slightly lenient. Threshold unchanged.
- No definite compile errors found. Open: RFC 6762 §10.2 says the cache-flush
  bit is only set in responses, but `ObserveSummary::cache_flush_records` also
  counts known-answer records in queries (statistic only; inventory unaffected).

## Follow-up (followup-03)

Validation: NOT_RUN. Static edit only; nothing was compiled or executed.

- Resolved the reviewer-21 open item: `Inventory::observe` increments
  `ObserveSummary::cache_flush_records` only when the message is a response
  (RFC 6762 §10.2). `records()` already covers exactly the answer, authority
  and additional sections.
- New integration test `cache_flush_statistic_counts_response_records_only`
  (`tests/inventory.rs`); `queries_count_unicast_bit_and_do_not_update_inventory`
  now also asserts the statistic is 0.
- Run later: `cargo test --test inventory` and the commands listed above.
