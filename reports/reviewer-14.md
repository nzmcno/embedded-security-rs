# reviewer-14 — independent static review (wave 6)

Date: 2026-12-19. Method: I only read the code. I did not run cargo, rustc,
rustfmt, tests, examples or scripts, and I made no state-changing git commands.
Every "compiles" judgement below is an **estimate**, not a compilation result.

Assigned crates: `embedded-sec-mqtt-policy`, `embedded-sec-coap-policy`.

## embedded-sec-mqtt-policy

Read: `Cargo.toml`, `src/{lib,error,types,header,wire,topic,packet,finding,validate,policy,monitor}.rs`,
`tests/{common/mod,packets,policy,robustness}.rs`, `examples/session_audit.rs`,
`fuzz/{Cargo.toml,fuzz_targets/parse_packet.rs}`, `README.md`,
`docs/{design,validation}.md`, `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`, `AGENTS.md`.

Definite errors fixed: **0**.

What I checked and found consistent:
- `src/wire.rs:20-38`: a Variable Byte Integer is at most 4 bytes. A continuation
  bit in the 4th byte gives `MalformedVariableByteInteger`, and a short input gives
  `Truncated`. The maximum value, 268,435,455, round-trips. The shift never goes
  above 21.
- I recomputed the Remaining Length of every hand-encoded packet byte by byte:
  - `src/packet.rs:743` and `:755`: 14 and 28.
  - `src/monitor.rs:211`: 5.
  - `tests/packets.rs:30`, `:55`, `:361` and `:432`: 14, 19, 9 and 6.
  - `examples/session_audit.rs:14-21`: 20, 6 and 8.
  - All array lengths match too.
- The CONNECT reserved flag (bit 0) is reported as `Violation::ConnectReservedFlagSet`
  (`src/validate.rs:121`).
- The password is only skipped (`src/packet.rs:606`). It is never stored, borrowed
  or printed. The user name is kept as a length unless the caller opts in, and the
  opt-in copy has a redacted `Debug`.
- MSRV: `split_at_checked` (1.80), `split_first_chunk`/`first_chunk` (1.77),
  let-else and `core::error::Error` (1.81) are all available.
- Borrows: `SessionMonitor::observe` borrows the disjoint fields `counters` and
  `ctx`. The `report` closures hold their borrows only until their last use.
- Derives over `[Option<Finding>; N]` and `[u8; 64]` are fine, and so is
  `[None; N]` in a `const fn`.
- Integration tests use only the public API, and use `#[non_exhaustive]` types in
  allowed ways (field assignment, variant construction, `let`-`else`).
- proptest's `std` feature turns on `regex-syntax`. I confirmed this in the local
  registry copy of 1.12.0.

Open issues: none blocking.

Compile confidence (estimate): **high**.

## embedded-sec-coap-policy

Read: `Cargo.toml`, `src/{lib,error,header,option,message,finding,validate,policy,monitor}.rs`,
`tests/{common/mod,messages,policy,robustness}.rs`, `examples/datagram_audit.rs`,
`fuzz/{Cargo.toml,fuzz_targets/parse_message.rs}`, `README.md`,
`docs/{design,validation}.md`, `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`, `AGENTS.md`.

Definite errors fixed: **1**. It is a test derivation comment; the code was already
correct.
- `src/option.rs:541`: the comment described header byte `0x0D` (delta 0), but the
  bytes are `0x3D` (delta 3, Uri-Host, length 13 + 2 = 15). I corrected the
  comment. The assertions were already right. I also added a matching line to
  `CHANGELOG.md`.

What I checked and found consistent:
- RFC 7252 §3.1, in `src/option.rs:351-376`:
  - Nibble 13 means 1 extra byte, value + 13.
  - Nibble 14 means 2 extra bytes, big-endian, value + 269.
  - Nibble 15 is an error (`ReservedOptionDelta` / `ReservedOptionLength`) unless
    the whole byte is the 0xFF payload marker, which the iterator handles.
  - The option number is accumulated in `u32` and checked against 65,535.
- §5.4.6 option properties: critical = odd number, unsafe = bit 1, and
  NoCacheKey = `(n & 0x1E) == 0x1C`. I re-derived these for all 20 registered
  options against RFC 7252 Table 4, RFC 7641, RFC 7959 and RFC 8613, and checked
  the registry lengths, formats and repeatability.
- OSCORE (option 9): I fetched RFC 8613 §2 on 2026-12-19. The table there is
  labelled Figure 3, not Figure 2. It says the option is critical, safe to forward,
  part of the cache key, not repeatable, and 0–255 bytes long. 9 is odd with bit 1
  clear, so the code (`is_unsafe(9) == false`), the registry entry and the unit-test
  table already match. No change was needed.
- I recomputed the hand derivations:
  - Block values: 0x16 gives NUM 1 and SZX 6 (1024 bytes); 0x1E gives NUM 1, M 1,
    SZX 6.
  - Block1 0x0434: NUM 67, SZX 4, end offset 17,408. Block1 0xF4: end offset
    4,096, exactly at the limit.
  - Overflow case: 64,991 + 269 = 65,260, then + 525 overflows.
  - Extended option numbers 270, 2048, 65,001 and 300; Proxy-Uri at 1034/1035
    bytes.
  - Every hand-encoded datagram in `tests/messages.rs` and the example.
- `Debug` for `Message`, `CoapOption` and `Options` prints lengths only.
- MSRV, borrows, derives and use of the public API by integration tests are all
  fine.

Open issues (design notes, not errors):
- `validate.rs` reports repeated elective non-repeatable options and out-of-range
  lengths as violations. RFC 7252 §5.4.5 and §5.4.3 say to treat these "like an
  unrecognized option", which means they are silently ignored when the option is
  elective. The crate documents this as a deliberate stricter choice.

Compile confidence (estimate): **high**.
