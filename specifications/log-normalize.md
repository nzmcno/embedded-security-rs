# Specification: embedded-sec-log-normalize

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED |
| Validation | NOT_RUN |
| Owner | agent-22 |

## Problem

Defensive tooling on a microcontroller (or a host processing device logs offline)
receives single log lines in several formats: RFC 5424 syslog, legacy BSD syslog
(RFC 3164), ESP-IDF console logs and `key=value` logfmt. Analysis and export layers
need one bounded, allocation-free, normalized view (severity, time, source, message,
fields) plus a safe export path that escapes control characters and redacts
caller-listed field keys (for example `password`, `token`) before data leaves the
device.

## Non-goals

- No log transport (UDP/TCP/TLS syslog), no file I/O, no clocks, no buffering of
  multi-line records. Input is one line supplied by the caller.
- No full RFC 3164 conformance: RFC 3164 is informational and describes observed
  practice; the parser is explicitly a heuristic.
- No time-zone database: only numeric offsets / `Z` are converted to Unix seconds.
- No regex/grok pattern language, no content-based secret detection in free text
  (only field-key redaction).
- No CBOR/MessagePack export (JSON Lines only).

## Evidence of gap

Checked 2026-12-19 via `https://crates.io/api/v1/crates?q=<terms>` (terms: `syslog parser`,
`rfc5424`, `logfmt`, `esp log parser`, `log normalize no_std`) and per-crate API
records `https://crates.io/api/v1/crates/<name>` / `<name>/<version>/dependencies`.
Negative search results are not proof of absence.

| Crate | Version | URL | What it does | What is missing | License |
|---|---|---|---|---|---|
| syslog_loose | 0.24.0 | https://crates.io/crates/syslog_loose | Loose RFC 5424/3164 parser | Depends on `jiff` + `nom`; `rust_version` 1.85 (> 1.81 floor); returns `Result<_, String>` in parse API (lib.rs) so needs alloc; no logfmt/ESP-IDF; no export/redaction | MIT |
| syslog_rfc5424 | 0.11.1 | https://crates.io/crates/syslog_rfc5424 | RFC 5424 parser | Depends on `time`, `thiserror`; `rust_version` 1.88; no other formats; no bounded export | ISC |
| syslog_proto | 0.1.0-alpha0 | https://crates.io/crates/syslog_proto | I/O-free syslog (category `no-std`) | Alpha; depends on `chrono`, `nom`, `heapless`, `tap`, `thiserror`; no ESP-IDF/logfmt/redaction | MIT |
| rsyslog | 0.1.5 | https://crates.io/crates/rsyslog | RFC 5424 parser | `nom` 7 + `nom-regex`; license metadata "non-standard" | non-standard |
| tpt-logfmt-parse | 0.3.0 | https://crates.io/crates/tpt-logfmt-parse | Zero-copy logfmt parser, no deps | logfmt only; no_std status not verified (lib.rs not inspected); no normalization | MIT OR Apache-2.0 |
| logfmt-zerocopy | 0.1.3 | https://crates.io/crates/logfmt-zerocopy | logfmt parser | logfmt only; no_std not verified | MIT |
| logforth-logfmt | 0.2.0 | https://crates.io/crates/logforth-logfmt | logfmt encoder/decoder | `rust_version` 1.91; logfmt only | Apache-2.0 |

No crate found that combines RFC 5424 + RFC 3164 + ESP-IDF + logfmt into a single
normalized, bounded, no-alloc view with redacting JSON Lines export. Decision
**CREATE**, zero non-dev dependencies (the parsers are small grammar subsets).

## Public API (sketch)

```rust,ignore
pub struct Limits { max_line_len, max_sd_elements, max_sd_params, max_logfmt_pairs } // Limits::DEFAULT
pub fn parse_rfc5424<'a>(line: &'a [u8], limits: &Limits) -> Result<Rfc5424Record<'a>, ParseError>;
pub fn parse_rfc3164<'a>(line: &'a [u8], limits: &Limits) -> Result<Rfc3164Record<'a>, ParseError>;
pub fn parse_esp_idf<'a>(line: &'a [u8], limits: &Limits) -> Result<EspIdfRecord<'a>, ParseError>;
pub fn parse_logfmt<'a>(line: &'a [u8], limits: &Limits) -> Result<LogfmtLine<'a>, ParseError>;
pub fn parse_rfc3339(text: &[u8]) -> Result<DateTime, ParseError>;      // DateTime::unix_seconds()
pub fn days_from_civil(y: i64, m: u8, d: u8) -> i64;                     // Hinnant
pub fn normalize<'a>(line: &'a [u8], limits: &Limits) -> Result<NormalizedRecord<'a>, ParseError>; // auto-detect
impl From<Rfc5424Record<'a>> for NormalizedRecord<'a> (and the other three formats)
pub struct NormalizedRecord<'a> { format, severity, facility, time, source, message, fields() }
pub struct Text<'a>;   // borrowed raw text + escape style; bytes() unescapes lazily
pub struct ExportPolicy<'p> { redact_keys: &'p [&'p [u8]], max_fields, max_text_bytes }
pub fn write_json_line<W: core::fmt::Write>(rec: &NormalizedRecord<'_>, policy: &ExportPolicy<'_>, out: &mut W) -> Result<ExportStats, core::fmt::Error>;
```

## Input/output formats

- **RFC 5424** (§6 ABNF): `<PRI>VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP STRUCTURED-DATA [SP MSG]`.
  PRIVAL 0..=191 (1-3 digits) → facility = PRI / 8, severity = PRI % 8 (§6.2.1);
  VERSION = NONZERO-DIGIT 0*2DIGIT; NILVALUE `-`; HOSTNAME ≤ 255, APP-NAME ≤ 48,
  PROCID ≤ 128, MSGID ≤ 32 PRINTUSASCII (33..=126); SD-NAME 1..=32 PRINTUSASCII except
  `=`, SP, `]`, `"`; PARAM-VALUE escapes `\"`, `\\`, `\]` (§6.3.3, any other backslash is
  literal); MSG with optional UTF-8 BOM `EF BB BF` (§6.4) which is stripped and flagged.
- **TIMESTAMP** (RFC 5424 §6.2.3 / RFC 3339 §5.6 subset): `YYYY-MM-DDTHH:MM:SS[.frac]Z|±HH:MM`,
  uppercase `T`/`Z` only, 1..=9 fraction digits (5424 limits to 6; logfmt producers often
  emit 9), seconds 00..=59 (leap second 60 rejected, 5424 §6.2.3), day validated against
  month length and Gregorian leap rule. Unix seconds via Howard Hinnant's
  `days_from_civil` (public domain, http://howardhinnant.github.io/date_algorithms.html).
- **RFC 3164 heuristic**: optional `<PRI>`, optional `Mmm dd hh:mm:ss` + SP + HOSTNAME,
  optional TAG (`[A-Za-z0-9_./-]`, ≤ 48) with optional `[pid]`, terminated by `:`;
  remainder is the message. No year → time is exposed as unparsed text only.
- **ESP-IDF** (Espressif logging docs, "Log Format"): optional leading ANSI SGR
  colour sequence (`ESC [ digits ; ... m`), level letter `E W I D V`, optional
  ` (timestamp)` (digits = milliseconds since boot; other forms kept as text), optional
  ` tag`, `:` then optional single space and the message; trailing SGR reset stripped.
- **logfmt** (no formal spec; behaviour of go-logfmt used as reference, not code):
  whitespace-separated `key[=value]`, key = bytes > 0x20 except `=` and `"`, value is
  bare (until whitespace, must not contain `"`) or quoted with escapes `\" \\ \n \r \t`
  (other escapes kept literally). Normalization maps `level|lvl|severity`,
  `ts|time|timestamp`, `msg|message` keys.
- **Export**: one JSON object per line terminated by `\n` (JSON Lines). Strings are
  JSON-escaped (RFC 8259 §7); C0, DEL and C1 control characters are emitted as
  `\u00XX`; invalid UTF-8 becomes `\ufffd`. Redacted values become `"[REDACTED]"`.

## Invariants

- Parsers never panic, never allocate, never recurse; every loop is bounded by the
  input length and the `Limits` counters.
- All returned slices borrow the caller's line. Structured data and logfmt pairs are
  fully validated during parsing; the iterators re-scan validated bytes and therefore
  cannot yield errors.
- Export never writes a field value whose key matches `redact_keys`
  (ASCII case-insensitive) and never writes more than `max_fields` fields.

## Resource limits

Defaults: `max_line_len` 2048, `max_sd_elements` 16, `max_sd_params` 64,
`max_logfmt_pairs` 64. `NormalizedRecord` ≈ 15 machine words + 4 slice pairs
(≈ 120 bytes on 32-bit, estimate). Export uses O(1) stack (4-byte UTF-8 pending buffer).
Parsing is O(line length); `fields()` iteration is O(line length).

## Error model

`ParseError` (`#[non_exhaustive]`, Copy, Display, `core::error::Error`): `Empty`,
`LineTooLong`, `InvalidPri`, `InvalidVersion`, `InvalidTimestamp`,
`InvalidField(HeaderField)`, `InvalidStructuredData`, `TooManySdElements`,
`TooManySdParams`, `InvalidEspIdf`, `InvalidLogfmt`, `TooManyPairs`,
`UnrecognizedFormat`. Export returns `core::fmt::Error` from the writer.

## Dependencies / features

No runtime dependencies. Features: `alloc`, `std` (reserved; no API differences).
Dev: `proptest = "1"`. Fuzz: `libfuzzer-sys`.

## Licensing rationale

MIT OR Apache-2.0, independently written from RFC 5424, RFC 3164, RFC 3339, RFC 8259,
Espressif public documentation and Howard Hinnant's public-domain algorithm description.
No code copied from GPL tools (rsyslog, syslog-ng).

## Threat model

Adversarial log lines (attacker-controlled hostnames, messages, SD params): bounded
parsing, no panics, control-character injection neutralised on export (terminal escape
injection, JSON breaking, log forging via embedded newlines), secrets in known keys
redacted before export. `Text` Debug prints only length/escape style. Not covered:
secrets embedded in free-text messages, identifiers in hostnames (callers may drop
`host` via policy `include_source = false`).

## Synthetic examples

- RFC 5424 §6.5 examples 1–4 (documentation domains / TEST-NET addresses).
- `I (1234) wifi: connected` ; `\x1b[0;31mE (56) boot: failed\x1b[0m`
- `level=warn ts=2024-02-29T12:00:00Z msg="disk \"low\"" user=alice password=hunter2`

## Acceptance cases

1. RFC 5424 example 1 → facility 4, severity Critical, unix 1065910455, BOM flagged.
2. Example 2 offset `-07:00` → unix 1061727255.
3. Example 3/4 SD iteration yields 3 params / 2 elements, escapes decoded.
4. Malformed: PRI 192, missing `>`, version 0, `2023-02-29`, seconds 60, lowercase `t`,
   unterminated SD, SD-NAME > 32, header fields over limits → typed errors.
5. ESP-IDF colour stripped, uptime parsed, tagless `I (5): msg` accepted.
6. logfmt quoted escapes decoded, unterminated quote rejected, pair limit enforced.
7. Export escapes `\n`, `ESC`, `"`; redacts `password`; `max_fields` truncation counted.
8. proptest + fuzz: arbitrary bytes never panic in any parser or export.

## Validation status

NOT_RUN.

## Amendment (followup-03, 2026-12-19)

- RFC 5424 VERSION other than 1 is rejected by default
  (`ParseError::UnsupportedVersion`); `Limits::allow_unknown_rfc5424_version`
  restores acceptance.
- An unescaped `]` in PARAM-VALUE is accepted by default and reported by
  `StructuredData::has_unescaped_bracket()`; `Limits::strict_sd_param_escapes`
  rejects it (`InvalidStructuredData`). Validation: NOT_RUN.
