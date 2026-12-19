# Design

See also `../../../specifications/log-normalize.md` (authoritative spec).

## Problem

Normalize single, untrusted log lines from several formats into one bounded view
and export them safely (escaped, redacted) without heap allocation.

## Non-goals

Transport, framing, multi-line records, time-zone databases, content-based secret
detection, CBOR export.

## Evidence of gap (links, date checked)

2026-12-19, crates.io API: `syslog_loose` 0.24.0 (MIT, jiff+nom, MSRV 1.85, String
errors), `syslog_rfc5424` 0.11.1 (ISC, time+thiserror, MSRV 1.88), `syslog_proto`
0.1.0-alpha0 (MIT, chrono+nom+heapless), `rsyslog` 0.1.5 (non-standard license),
`tpt-logfmt-parse` 0.3.0, `logfmt-zerocopy` 0.1.3, `logforth-logfmt` 0.2.0 (MSRV 1.91).
None combine the four formats with a bounded redacting export. Absence in search is
not proof of absence.

## Public API

Per-format parsers return borrowed records; `From<...> for NormalizedRecord`;
`normalize` auto-detects; `write_json_line` exports. `Text` carries raw bytes + escape
style and decodes lazily, so no buffers are needed for unescaping.

## Input/output formats

See the spec. Structured data and logfmt lines are validated fully at parse time; the
iterators (`SdElements`, `SdParams`, `LogfmtPairs`, `Fields`) re-scan the validated
bytes with the same functions and fuse on any (impossible) inconsistency.

## Invariants

- No `unsafe`, no indexing with input-derived offsets (all `get`/cursor based).
- No recursion; every loop consumes input or is bounded by a constant.
- `Text`, `StructuredData`, `LogfmtLine` and iterators have content-free `Debug`.
- Export writes no raw control characters except the final `\n`.

## Resource limits (estimates)

`Limits::DEFAULT` = 2048 / 16 / 64 / 64. `NormalizedRecord` ≈ 120 bytes (32-bit).

## RFC 5424 conformance options (followup-03)

`Limits` also carries two conformance flags, both `false` by default:

- `allow_unknown_rfc5424_version`. RFC 5424 §6.2.2 defines only VERSION `1`, and a
  later version may change the header layout, so parsing it with the version-1 grammar
  could mislabel fields. Default: reject with `ParseError::UnsupportedVersion` (distinct
  from `InvalidVersion`, which stays for malformed digits). Opt-in: accept and keep the
  value in `Rfc5424Record::version`.
- `strict_sd_param_escapes`. RFC 5424 §6.3.3 requires `]` inside PARAM-VALUE to be
  escaped. An unescaped `]` cannot end the value early (only an unescaped `"` does), so
  the parse is unambiguous. Default: lenient, so lines from senders that do not escape
  `]` still parse; the leniency is reported per record through
  `StructuredData::has_unescaped_bracket()`. Opt-in strict mode rejects with
  `InvalidStructuredData`. Unescaped `"` and `\` are not separate cases: `"` ends the
  value, and §6.3.3 itself says a backslash before another byte is a literal backslash.

The asymmetry is deliberate: a wrong VERSION puts the meaning of every field in doubt,
while a bare `]` only breaks a rule about how the value is written. `normalize` uses the
same `Limits`, so a VERSION 2 line with the RFC 5424 shape returns `UnsupportedVersion`.
It does not fall back to another format.

## Error model

`ParseError` (Copy, `#[non_exhaustive]`, Display, `core::error::Error`); export uses
`core::fmt::Error`.

## Dependencies and features

None at runtime. `alloc`/`std` reserved.

## Threat model

Adversarial lines: bounded work, no panics, terminal-escape and log-forging injection
neutralised on export, configurable redaction, optional omission of source identifiers.

## Open questions

- Should `NormalizedRecord` carry the RFC 5424 VERSION and the unescaped-`]` flag? They
  are currently only on `Rfc5424Record` / `StructuredData`.

- Should RFC 5424 MSG be validated as UTF-8 when the BOM is present? (Currently not; export replaces invalid sequences.)
- Should key redaction also support prefix/suffix matching (e.g. `*_token`)?
- RFC 6587 framing for TCP syslog could be a separate adapter.
