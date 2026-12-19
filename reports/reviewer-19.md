# reviewer-19 — independent static review (wave 6)

Date: 2026-12-19. Method: reading only. No cargo, rustc, rustfmt, tests,
examples or scripts were run; no state-changing git commands. Every
"compiles" judgement below is an **estimate**, not a compilation result.

Assigned crates: `embedded-sec-snmp-metadata`, `embedded-sec-protocol-identify`.

## embedded-sec-snmp-metadata

Read: `Cargo.toml`, `src/{lib,error,ber,message,pdu,oid,varbind,community,analysis,tally}.rs`,
`tests/{messages,findings,properties}.rs`, `tests/common/mod.rs`,
`examples/inspect.rs`, `fuzz/Cargo.toml`, `fuzz/fuzz_targets/parse_message.rs`,
`README.md`, `docs/{design,validation}.md`, `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`.

Definite errors fixed: **0**.

Checked and found consistent:
- MSRV 1.81 APIs: `split_at_checked` (1.80), `first_chunk` (1.77),
  `is_some_and` (1.70), let-else, `core::error::Error` (1.81). Const fns are
  const-legal (`with_known_default_communities` consumes a `Copy` value;
  `[None; MAX_FINDINGS]` of a `Copy` type; `Reader::new(&[])` in `VarBindList::empty`).
- Derives: `Message`/`Pdu`/`VarBindList` `PartialEq + Eq + Debug` chains are
  complete (`Reader` derives `PartialEq, Eq`; manual redacting `Debug` on
  `Tlv`, `Reader`, `EngineId`, `ParseOptions`, `VarBindList`, `VarBinds`).
- `src/ber.rs:117-156` `read_tlv`: definite lengths, `0x80` → `IndefiniteLength`,
  long form ≤ 4 octets (`0xFF` → `LengthTooLong`), `u32` accumulation cannot
  overflow; `split_at_checked` for content. `decode_i64`/`decode_u64`: X.690
  §8.3.2 minimality on the first nine bits, ≤ 8 (≤ 9 with leading `0x00`) octets.
- `src/oid.rs:136-185`: first sub-identifier split by `40*x+y` (<40, <80, else 2);
  base-128 with `checked_mul(128)`/`checked_add` → `OidArcOverflow`; leading
  `0x80` → `InvalidOid`. Recomputed: `81 FD 59` = 32473, `81 34` = 2.100,
  `8F FF FF FF 7F` = `u32::MAX`, `90 80 80 80 00` overflows.
- `src/pdu.rs:36-49`: tags `0xA0..=0xA8`, rest of `0xA0..=0xBE` → `Unknown`.
- `src/message.rs:180-207`: msgFlags auth `0x01`, priv `0x02`, reportable
  `0x04`; `(false, true)` → `PrivWithoutAuth`; `parse_v3` requires a one-octet
  msgFlags (`InvalidMsgFlags`).
- `src/community.rs:11-17` vs `subtle` 2.6.1 (`~/.cargo/registry/src/*/subtle-2.6.1/src/lib.rs:289-331`):
  `[T]::ct_eq` returns `Choice::from(0)` on length mismatch, so differing-length
  candidates are correctly non-matches; every candidate is evaluated and OR-ed
  (`BitOrAssign for Choice`), result via `From<Choice> for bool`. Method call on
  `&&[u8]` autoderefs to the `[u8]` impl. Tests `publi`/`publicc`/empty cover it.
- `tests/messages.rs:27-31` 40-byte v2c vector verified byte by byte: 30 26 |
  02 01 01 | 04 06 70 75 62 6C 69 63 | A0 19 | 02 01 01 | 02 01 00 | 02 01 00 |
  30 0E | 30 0C | 06 08 2B 06 01 02 01 01 01 00 | 05 00; lengths 12/14/25/38
  correct; total 40; matches `v2c_get(b"public")` from the test encoder.
- Every integration expectation recomputed (findings per message, v3 levels and
  privacy mismatch, tally 7 parsed / 1 malformed / v2c 5 / NoSuchName 2 /
  AuthorizationError 1 / NoError 2 / unknown 1 / non-zero total 4).
- Glob import `use common::*` + local `let pdu`/`oid` bindings: no call to the
  shadowed helper after shadowing.
- No input-reachable panic; depth ≤ 5 of `MAX_DEPTH` 8; loops bounded.
- THIRD_PARTY_NOTICES lists `subtle`, `proptest`, `libfuzzer-sys`; `subtle`
  2.6.1 is edition 2018 (below MSRV floor); docs/validation.md says NOT_RUN.

Open (non-blocking):
- `const DEFAULTS: &[&[u8]] = &[b"public", b"private"]` (src/community.rs:23,
  tests, example, fuzz) relies on element coercion from the annotated type;
  this is standard and expected to compile.

Compile confidence (estimate): **high**.

## embedded-sec-protocol-identify

Read: `Cargo.toml`, `src/{lib,types,identify,matchers}.rs`,
`tests/{identify,properties}.rs`, `examples/classify.rs`, `fuzz/Cargo.toml`,
`fuzz/fuzz_targets/identify.rs`, `README.md`, `docs/{design,validation}.md`,
`THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`.

Definite errors fixed: **0**.

Author compile-risk notes, resolved:
- `src/matchers.rs:187` `const HTTP_METHODS: [&[u8]; 9]` and `:555`
  `const LINES: [&[u8]; 2]`: byte strings of different lengths; the annotated
  element type is the coercion target for every element, so they compile as
  written. Only unannotated contexts (`let x = [b"GET", b"POST"]`, `vec![..]`)
  fail; none exist in either crate. Note: the suggested "explicit" form
  `&b"GET "[..]` would itself **fail** inside a `const` (range indexing calls the
  non-const `Index` trait); `b"GET " as &[u8]` would be the const-safe form.
  No change made.
- Integer-literal inference in slice comparisons: `:580`
  `p.get(4..8)? != [0xFE, b'S', b'M', b'B']`, `:681` `!= [99, 130, 83, 99]`
  (single candidate impl `PartialEq<[A; N]> for &[B]` → `u8`), `:650`
  `neg.get(2..4) == Some(&[0x08, 0x00][..])` (`Option<T>: PartialEq<Option<T>>`
  → `u8`). All compile.
- Other: `[Protocol; Self::COUNT]` in a non-generic impl is allowed; `static
  TABLE` of `fn(&[u8]) -> Option<Hit>` is `Sync`; `MatcherSet::ALL`
  `(1 << Protocol::COUNT) - 1` types as `u32`; `a & b != 0` parses as
  `(a & b) != 0`; module `identify` and fn `identify` live in different namespaces.

Protocol rules checked:
- SMB2 (`:573-599`): NetBIOS session byte 0 = `0x00`, 24-bit length ≥ 64,
  `FE 'S' 'M' 'B'` at 4..8, StructureSize 64 LE at absolute 8 (SMB2 offset 4),
  CreditCharge 10..12, Status 12..16, Command LE at absolute 16 (SMB2 offset 12),
  end 18. Author's fix confirmed correct; test vector bytes 16/17 = 0 (command),
  18 = 0x1F (credits).
- STUN (`:698-719`): type top two bits zero, length % 4, cookie `0x2112A442` at
  4..8, ≥ 20 bytes. Correct.
- TLS (`:86-141`): type 20..=23, version `0x0300..=0x0304`, length 1..=18432
  (2^14 + 2048 = 0x4800); ClientHello type at 5, 24-bit length at 6..9,
  legacy_version at 9..11, evidence end 11. Correct.
- Every vector in `tests/identify.rs` re-run by hand through all 15 matchers;
  uniqueness and ranking assertions hold (e.g. SSH banner w/o transport →
  SSH Certain + CoAP Low via TKL 3 / class 2 / option byte `0x2D`; DNS opcode 10
  for "M-SEARCH"/"NOTIFY", 13 for "hello"; Modbus protocol ids 0x0100/0x0066/
  0x0013/0x0016; STUN lengths 0x66/0x13/0x16 not multiples of 4).
- All-zero (Modbus length 0, SMB2 length 0 < 64, STUN cookie), all-0xFF (QUIC
  version ≠ 1) and prose inputs rejected at every length 0..=300.
- `evidence.end <= payload.len()` holds for every matcher (property test and
  fuzz invariant are sound).
- No input-reachable panic: reads via `get`/`first_chunk`; DNS walk checked;
  RDP `tpkt_len - 8` guarded by `tpkt_len >= 19`; fuzz `&rest[2..]` guarded by
  `first_chunk::<2>()`.

Open (non-blocking, design):
- TLS record versions `0x0300` and `0x0304` are accepted although RFC 8446 §5.1
  fixes `legacy_record_version` at `0x0303` (or `0x0301` for an initial
  ClientHello); documented in README, lenient by design, left unchanged.

Compile confidence (estimate): **high**.
