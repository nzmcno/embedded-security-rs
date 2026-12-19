# embedded-sec-ndef-inspect

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, allocation-free validation of NFC Forum NDEF messages and Type 2 Tag
TLV areas **supplied by the caller**, plus defensive policy findings for
content that deserves review (non-HTTPS links, IP-literal hosts, credentials in
URIs, Wi-Fi credential tokens, unexpected application types). Intended for
authorized assessment of tags in your own estate, for kiosk/inventory
firmware that must reject malformed tags, and for offline analysis.

The ESP32-S3 has **no NFC radio**: reading tags needs an external reader front
end (EXTERNAL_HARDWARE). This crate never talks to hardware; it analyses bytes.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD (acquisition: EXTERNAL_HARDWARE) |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| Non-dev dependencies | none |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved; no API difference in 0.1 |
| `std` | no | implies `alloc`; reserved |

## What it checks

- **Record framing** (`parse_record`, `records`): header flags MB/ME/CF/SR/IL/TNF,
  1- or 4-octet payload length bounded by `Limits::max_payload_len`, ID length,
  borrowed type/ID/payload views.
- **Message structure** (`validate_message`): MB on first record only, ME on
  last record only, no trailing bytes, TNF 0x07 rejected, TNF Empty with zero
  lengths, TNF Unknown with zero type length, TNF Unchanged only in
  continuation chunks, chunk continuation rules, unterminated chunks, record
  count limit.
- **Well-known types** (`rtd`): Text (encoding flag, reserved bit, language
  code shape, UTF-8 / UTF-16 validity without allocation), URI (prefix table
  0x00–0x23, reserved codes), Smart Poster (nested message, URI count, action,
  size, type, icons).
- **Type 2 Tag TLVs** (`tlv`): NULL, Lock Control, Memory Control, NDEF
  Message (1- or 3-octet length), Proprietary, Terminator, unknown tags.
  Control TLV size 0 is read as 256 (`ControlTlv::size_units`); a
  non-minimal 3-octet length is accepted and reported by
  `Tlv::has_non_minimal_length`.
- **Policy findings** (`policy::assess_message`):

| Code | Severity | Class |
|---|---|---|
| `NDEF-URI-NON-HTTPS` | Low | Policy |
| `NDEF-URI-NO-SCHEME` | Low | Advisory |
| `NDEF-URI-IP-LITERAL` | Medium | Advisory |
| `NDEF-URI-USERINFO` | Medium | Advisory |
| `NDEF-URI-TOO-LONG` | Low | Policy |
| `NDEF-URI-RFU-PREFIX` | Low | Malformed |
| `NDEF-URI-BAD-UTF8` | Medium | Malformed |
| `NDEF-URI-CONTROL-CHAR` | Medium | Advisory |
| `NDEF-URI-EMPTY` | Low | Malformed |
| `NDEF-TEXT-MALFORMED`, `NDEF-TEXT-RFU-BIT`, `NDEF-TEXT-BAD-LANG` | Low | Malformed |
| `NDEF-TEXT-BAD-ENCODING` | Medium | Malformed |
| `NDEF-SP-ACTION` | Info | Informational |
| `NDEF-SP-URI-COUNT` | Medium | Malformed |
| `NDEF-SP-FIELD` | Low | Malformed |
| `NDEF-SP-NESTED` | Medium | Advisory |
| `NDEF-NESTED-MALFORMED` | Medium | Malformed |
| `NDEF-MIME-WATCHLIST` | Medium | Policy |
| `NDEF-MIME-MALFORMED` | Low | Malformed |
| `NDEF-EXT-UNLISTED` | Low | Policy |
| `NDEF-EXT-MALFORMED` | Low | Malformed |
| `NDEF-EMPTY-TYPE` | Low | Malformed |
| `NDEF-CHUNKED`, `NDEF-TNF-UNKNOWN`, `NDEF-WKT-UNRECOGNIZED` | Info | Informational |

## Example

```rust,ignore
use embedded_sec_ndef_inspect::policy::{assess_message, Findings, NdefPolicy};
use embedded_sec_ndef_inspect::tlv::find_ndef_message;
use embedded_sec_ndef_inspect::Limits;

// `area`: Type 2 Tag data area read by an external reader.
if let Ok(Some(tlv)) = find_ndef_message(area) {
    let mut findings: Findings<16> = Findings::new();
    let mut policy = NdefPolicy::new();
    policy.allowed_external_types = &["example.test:asset"];
    match assess_message(tlv.value(), &Limits::new(), &policy, &mut findings) {
        Ok(summary) => { /* summary.record_count, findings.iter() */ }
        Err(e) => { /* structurally invalid message: e */ }
    }
}
```

See `examples/inspect_type2_area.rs`.

## Resource use (estimates, not measurements)

- No heap. Parsing state: a few machine words per iterator.
- Assessment recursion is limited to one Smart Poster level
  (`policy::MAX_NESTING_DEPTH = 1`): at most two assessment frames.
- `Findings<N>`: roughly `N * 12..16` bytes plus 8–16 bytes of counters.
- Work: linear in input length; record count bounded by `Limits::max_records`
  (default 32), payload length by `Limits::max_payload_len` (default 8192).

## Limitations and unsupported cases

- Chunked payloads are validated structurally but not reassembled or
  interpreted (no caller buffer API yet).
- UTF-16 text is validated, never converted to a string.
- Handover (Hr/Hs/Hc), Signature, Device Information and other RTDs are not
  interpreted (reported as `NDEF-WKT-UNRECOGNIZED`). Wi-Fi tokens carried
  inside a Handover Select are only flagged if they appear as top-level or
  Smart Poster media records.
- Watch-listed payloads (e.g. Wi-Fi Simple Configuration) are deliberately
  never parsed.
- URI analysis is a shape check (scheme, userinfo, IPv4 dotted / bracketed IP
  literal). Integer or hex IPv4 hosts and IDN homographs are not detected.
- Type 1/3/4/5 tag layouts and the Type 2 capability container are out of
  scope.

## Reused crates vs. new code

All parsing and policy code is new, written from public descriptions of the
NFC Forum specifications (titles cited in `THIRD_PARTY_NOTICES.md`). Reviewed
alternatives: `ndef` / `nfc-forum-tags` (GPL-3.0-or-later, not usable as a
dependency of this permissive package), `ndef-rs` (std-only), `nanondef`
(0.0.1, heavy mandatory dependencies, no policy layer). Details in
`docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
