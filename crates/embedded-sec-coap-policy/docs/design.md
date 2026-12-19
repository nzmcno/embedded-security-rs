# Design

## Problem

Validate supplied CoAP datagrams on constrained devices without heap and report
format errors, rule violations and policy findings. Full specification:
`../../specifications/coap-policy.md`.

## Non-goals

RFC 8323 transports, OSCORE/DTLS processing, sending, proxying, deduplication,
building messages, payload (Content-Format) decoding.

## Evidence of gap (links, date checked)

Checked 2026-12-19 by downloading crate sources from static.crates.io and reading
`Cargo.toml` and `lib.rs`/parser modules (nothing built or run):

- coap-lite 0.13.3 (MIT OR Apache-2.0) https://crates.io/crates/coap-lite — crate
  docs say no_std use "does require allocation"; `extern crate alloc`.
- coap-message 0.3.7 (MIT OR Apache-2.0) https://crates.io/crates/coap-message —
  `#![no_std]` trait interface only.
- coap-message-utils 0.3.12 (MIT OR Apache-2.0)
  https://crates.io/crates/coap-message-utils — helpers over those traits;
  depends on minicbor.
- coap-numbers 0.2.11 (MIT OR Apache-2.0) https://crates.io/crates/coap-numbers —
  constants.
- minicoap 0.3.0 (MIT OR Apache-2.0) https://crates.io/crates/minicoap —
  `#![no_std]` zero-copy parser/builder, single `CoapParseError`, depends on
  `num_enum`; no registry-based validation or findings.
- coap-zero 0.3.0 (OLFL-1.3) https://crates.io/crates/coap-zero — full stack on
  embedded-nal 0.6 / heapless 0.7; license needs human review.

Queries: crates.io API `q=coap`, `q=coap+no_std`. Negative results are not proof
of absence.

Decision CREATE. A `minicoap` bridge behind a feature was considered and
declined: it would add a proc-macro dependency while this crate needs its own
error granularity anyway (each format error is a distinct, reportable cause).

## Public API

- `parse_message(&[u8]) -> Result<Message, Error>`; `Message::{options, first_option,
  has_option, token, payload, header}`
- `parse_options(&[u8]) -> Options` (iterator of `Result<CoapOption, Error>`)
- `OptionKind`, `OptionDefinition`, `ValueFormat`, `is_critical`, `is_unsafe`,
  `is_no_cache_key`, `is_reserved_option_number`, `decode_uint`, `BlockValue`
- `Code`, `CodeKind`, `Method`, `MessageType`, `Header`
- `validate_message(&Message, &mut Findings<N>) -> u32` (default policy) and
  `validate_message_with_policy(&Message, &CoapPolicy, &mut Findings<N>) -> u32`
  (reads only `strict_elective_options`)
- `assess_message(&Message, &MessageContext, &CoapPolicy, &mut Findings<N>) -> u32`
- `CoapMonitor::inspect(&[u8], &MessageContext, &CoapPolicy, &mut Findings<N>)`

One option decoder (`decode_one`) is shared by the validating pass in
`parse_message` and by the public iterator, so the two cannot disagree.

## Input/output formats

Input: the UDP payload of one datagram. Output: borrowed view; `Debug` prints
lengths only.

## Invariants

- Version 1, TKL ≤ 8, option numbers ≤ 65 535 (accumulated in `u32`), payload
  marker followed by ≥ 1 byte.
- `parse_message` success ⇒ `options()` yields only `Ok`.
- Known-option occurrence tracking uses a 20-bit mask (`OptionKind::index`).

## Resource limits (estimates)

No heap; `Findings<N>` caller-sized; `CoapMonitor` ~64 bytes; counters saturate.

## Error model

`Error` is `Copy`, `#[non_exhaustive]`, `Display` + `core::error::Error`. Rule
violations are findings, so one message can yield many. `Findings` counts dropped
entries; `validate_message`/`assess_message` return the produced count
(`validate_message*` counts `ProtocolViolation`s only, not Info notes).

## Malformed elective options (followup-03)

RFC 7252 §5.4.5: each supernumerary occurrence of a non-repeatable option "MUST
be treated like an unrecognized option"; §5.4.3: an option value whose length is
outside the defined range (in a request) "MUST be treated like an unrecognized
option"; §5.4.1: unrecognized elective options "MUST be silently ignored";
§5.4.6: odd number = critical, even = elective (quotes checked against the
rfc-editor.org text, 2026-12-19).

`CoapPolicy::strict_elective_options` (default `false`):

| Option class | default (`false`) | strict (`true`) |
|---|---|---|
| elective, repeated / wrong length | `IgnoredElectiveOption(v)` (Info), occurrence skipped, not counted | `ProtocolViolation(v)` (Medium) |
| critical, repeated / wrong length | `ProtocolViolation(v)` | `ProtocolViolation(v)` |

The Info note keeps the observation visible to an auditor while matching what a
conforming endpoint does. `CoapMonitor` counts the notes in
`Counters::ignored_elective_options`. The treatment is applied to responses as
well as requests (§5.4.3 names requests only).

## Dependencies and features

None at runtime; no features. Dev: proptest. Fuzz package: libfuzzer-sys. No
dependency on other packages in this repository.

## Threat model

Adversarial datagrams (extended deltas overflowing the option number, lengths
beyond the slice, marker-only payloads, many 1-byte options, invalid UTF-8). All
slicing is checked (`split_first_chunk`, `split_at_checked`, `get`); arithmetic
widened to `u32` or checked; loops consume input. No payload/option bytes in
`Debug`.

## Open questions

- Token-aware Observe tracking with a bounded table (const generic) instead of counts.
- Optional `minicoap` bridge if downstream users already depend on it.
- Request/response-specific option applicability checks.
