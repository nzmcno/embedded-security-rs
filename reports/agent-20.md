# Report agent-20

Date: 2026-12-19. Capabilities: `snmp-metadata` (P1), `protocol-identify` (P1).
Validation: NOT_RUN (no cargo/rustc executed; nothing compiled or tested).

## Decisions

| Capability | Decision | Package | Runtime deps |
|---|---|---|---|
| snmp-metadata | CREATE | `crates/embedded-sec-snmp-metadata` | `subtle` 2.5+ (`default-features = false`, BSD-3-Clause, 2.6.1 inspected locally) |
| protocol-identify | CREATE | `crates/embedded-sec-protocol-identify` | none |

Evidence (crates.io API + docs.rs source view, 2026-12-19) is in
`specifications/snmp-metadata.md` and `specifications/protocol-identify.md`.

## Static self-review (every authored file re-read as reviewer/compiler)

Fixed during review:

1. `ber.rs`: tests used `assert_eq!` on `Result<Reader, _>` without `Debug` for
   `Reader` → added a redacting manual `Debug` (remaining length + depth).
   Replaced `reader.clone()` on a `Copy` type with a copy binding.
2. `message.rs`: `UsmInfo::parse` rebinding simplified to `mut outer`;
   `parse_v3` used `crate::Limits` while `Limits` is local → unified.
3. `tests/messages.rs`: `with_known_default_communities(&[b"private"])` relied
   on rvalue promotion of a coerced temporary → replaced with a named `const`.
   A test named "excessive_nesting_rejected" asserted the opposite behaviour →
   renamed to `nested_constructed_value_is_not_descended` with an accurate comment.
4. `protocol-identify/matchers.rs`: **SMB2 command offset bug** — command was read
   at offset 12 (inside the Status field); MS-SMB2 §2.2.1 layout puts Command at
   header offset 12 = payload offset 16 → fixed, evidence end 18, spec updated.
5. `matchers.rs`: `TABLE` changed from `const` to `static` so `entry_for` can
   return `&'static Entry` without relying on promotion; DNS label bounds check
   no longer uses a discarded `get()?` expression; MQTT name/level table no
   longer relies on tuple-in-match coercion (named `&[u8]` consts + level range).
6. `identify.rs`: `best()` used constant indexing → `first().and_then(..)`;
   added `is_empty()` next to `len()` (clippy `len_without_is_empty`).
7. Coordinator MSRV rule applied: `subtle = "2.5"` (`default-features = false`).

Checked and believed correct (not compiled): MSRV 1.81 features only
(`split_at_checked` 1.80, `first_chunk` 1.77, `is_some_and` 1.70, let-else,
`core::error::Error`); no let-chains, no `is_none_or`; all public items
documented; no `unwrap`/`expect`/indexing on input-derived offsets in library
code; all loops bounded; no recursion; `subtle` API (`ConstantTimeEq for [T]`,
`Choice: BitOrAssign`, `From<Choice> for bool`) verified in local
`subtle-2.6.1/src/lib.rs`.

## Secrets / privacy

- SNMP community bytes are never stored: `CommunityInfo { len, matches_known_default }`
  only; comparison is constant-time over every caller-supplied candidate.
- USM user name, auth and priv parameters: lengths only. Engine IDs: redacting
  `Debug` (len + format); raw bytes only via explicit `EngineId::as_bytes`.
- `ParseOptions` Debug prints the count of known-default strings, not the strings.
- `protocol-identify` `Input` Debug prints payload length only.
- Fixtures synthetic: IANA PEN 32473 (RFC 5612 documentation), 192.0.2.1
  (TEST-NET-1), MAC 02:00:00:00:00:01, example.com, SSDP multicast group.

## Unresolved issues / assumptions

- Nothing compiled; integer-literal inference in slice comparisons and
  expected-type coercion in `&[&[u8]]` consts are assumed per rustc behaviour.
- snmp: negative Counter32/Gauge32/TimeTicks encodings (buggy agents) are
  rejected, not reinterpreted; `Error::DepthExceeded` is unreachable from
  `Message::parse` (max depth 5 < 8) and kept as a defensive bound; unknown
  versions are not validated beyond the version field.
- snmp severities and the GetBulk default limit (50) are judgements, not spec values.
- protocol-identify confidences are documented judgements without a measured
  false-positive rate; weak matchers (CoAP, NTP) can coincide on arbitrary data
  when no transport is given (tested and documented: SSH banner → CoAP Low).
- protocol-identify: plain TPKT/X.224 is reported as RDP `Low` (shared with
  ISO-TSAP users); SMB1, QUIC v2, DNS over TCP, SSDP responses not identified.
- `proptest`/`libfuzzer-sys` licenses marked UNVERIFIED (dev/fuzz only).
- Features `alloc`/`std` are reserved with no effect in both packages.
