# embedded-sec-log-normalize

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, allocation-free parsing and normalization of single log lines for
authorized defensive monitoring and offline analysis on microcontrollers or hosts.
Parses RFC 5424 syslog (with STRUCTURED-DATA and RFC 3339 timestamps converted to
Unix seconds), RFC 3164 BSD syslog (heuristic), ESP-IDF console lines
(`I (1234) tag: message`, ANSI colours stripped) and logfmt `key=value` lines into one
`NormalizedRecord` view, and exports it as JSON Lines through `core::fmt::Write` with
control characters escaped and caller-listed keys (e.g. `password`, `token`) redacted.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API difference today |
| `std` | no | implies `alloc`; reserved |

No runtime dependencies.

## Example

```rust,ignore
use embedded_sec_log_normalize::{normalize, write_json_line, ExportPolicy, Limits};

let record = normalize(b"level=warn msg=\"retrying\" token=abc", &Limits::DEFAULT)?;
for field in record.fields() {
    // field.group (RFC 5424 SD-ID), field.key, field.value (lazy unescape)
}
let mut out = String::new(); // or any fixed-capacity core::fmt::Write sink
let stats = write_json_line(&record, &ExportPolicy::new(&[b"token"]), &mut out)?;
// {"format":"logfmt","severity":"warning","message":"retrying","fields":[...,{"key":"token","value":"[REDACTED]"}]}
```

See `examples/normalize_lines.rs`.

## API overview

| Item | Purpose |
|---|---|
| `parse_rfc5424`, `Rfc5424Record`, `StructuredData`, `SdElement`, `SdParam` | RFC 5424 §6 |
| `parse_rfc3164`, `Rfc3164Record` | RFC 3164 heuristic |
| `parse_esp_idf`, `EspIdfRecord` | ESP-IDF log format |
| `parse_logfmt`, `LogfmtLine`, `LogfmtPair` | logfmt |
| `parse_rfc3339`, `DateTime`, `days_from_civil` | RFC 3339 subset, Hinnant civil-date algorithm |
| `normalize`, `detect_format`, `NormalizedRecord`, `Field`, `Source`, `RecordTime` | Common view |
| `Text`, `Escapes`, `TextBytes` | Borrowed text with lazy unescape; redacting `Debug` |
| `write_json_line`, `ExportPolicy`, `ExportStats` | JSON Lines export |
| `Limits` | Line length, SD element/param and logfmt pair caps; RFC 5424 conformance options (`allow_unknown_rfc5424_version`, `strict_sd_param_escapes`) |

## Resource use (estimates, not measurements)

- No heap. Parsing is O(line length) with a constant number of stack words.
- `NormalizedRecord` ≈ 120 bytes on a 32-bit target (estimate from field sizes).
- Export keeps a 4-byte UTF-8 buffer and a few counters on the stack.
- Defaults: 2048-byte lines, 16 SD-ELEMENTs, 64 SD-PARAMs, 64 logfmt pairs.

## Limitations and unsupported cases

- One line per call; no transport, framing (RFC 6587 octet counting) or multi-line joining.
- RFC 5424 VERSION: only `1` is defined (§6.2.2). Other well-formed values (`2..=999`)
  fail with `ParseError::UnsupportedVersion` by default. With
  `Limits::with_unknown_rfc5424_version(true)` they are parsed with the version-1 grammar
  and kept in `Rfc5424Record::version`; `NormalizedRecord` does not carry the version.
- RFC 5424 PARAM-VALUE: an unescaped `]` (§6.3.3 requires `\]`) is accepted by default
  and reported by `StructuredData::has_unescaped_bracket()`;
  `Limits::with_strict_sd_param_escapes(true)` rejects it with `InvalidStructuredData`.
  A backslash before any byte other than `"`, `\` or `]` is a literal backslash, as the
  RFC specifies, in both modes. `NormalizedRecord` does not carry the flag.
- RFC 3164 parsing is heuristic; timestamps without a year are kept as text only.
- Time zones other than numeric offsets/`Z` are not supported; leap seconds are rejected;
  `T`/`Z` must be uppercase.
- ESP-IDF: only colour sequences at the line ends are stripped (embedded ones are
  escaped on export); system-time timestamps are kept as text.
- logfmt has no formal spec; the accepted grammar is documented in `src/logfmt.rs`.
- Redaction is by field key only; secrets inside free-text messages are not detected.
- Truncation at `max_text_bytes` may cut a UTF-8 sequence (written as `\ufffd`).

## Reused crates vs. new code

All parsing and export code is new and dependency-free (see `docs/design.md` for the
crate comparison). Specifications: RFC 5424, RFC 3164, RFC 3339, RFC 8259, Espressif
ESP-IDF logging docs, Howard Hinnant's public-domain `days_from_civil` algorithm.

## License

Licensed under either of MIT or Apache-2.0 at your option.
