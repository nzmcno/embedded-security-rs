# Report agent-12

Date: 2026-12-19. Capabilities: `mdns-inventory`, `ssdp-observation`, `ntp-observation` (P1). Decision for all three: **CREATE**. Validation: **NOT_RUN** (nothing compiled or executed; no cargo/rustc/rustfmt/scripts invoked; no git state changes).

## Research summary

crates.io API queried with a generic user agent; `no_std` claims checked against crate sources or docs.rs source view where cited (details and URLs in the specifications).

- mDNS: `mdns-sd` 0.23.1 (std, responder/querier), `mdns-proto` 0.3.0 (no_std protocol state), `edge-mdns` 0.9.0 (no_std responder on `domain`), `simple-dns` 0.13.1 (needs `alloc`), `domain` 0.13.1 (BSD-3 codec). None keeps a bounded DNS-SD inventory with typed findings.
- SSDP: `cotton-ssdp` 0.1.0 (no_std engine, CC0, active client/server), `ssdp-client` 2.1.0 (std/async client), `ssdp` 0.7.0 (old std), `httparse` 1.10.1 (no_std HTTP/1 parser, checked locally; request-line rules differ from HTTPU needs). None validates UDA headers or reports findings.
- NTP: `sntpc` 0.11.0 (no_std client), `ntp-proto` 2.0.0-alpha (ntpd-rs, not no_std), `ntp_usg-proto` 5.0.0, `packet-dissector-ntp` 0.6.3, `ntp` 0.5.0. None reports anomaly findings for supplied packets.

All three packages have zero runtime dependencies (dev: `proptest` 1, MIT OR Apache-2.0; fuzz crate: `libfuzzer-sys` 0.4, (MIT OR Apache-2.0) AND NCSA). The mDNS reader duplicates part of agent-06's DNS reader by design; documented in `crates/embedded-sec-mdns-inventory/docs/design.md`.

## Static self-review (every file re-read as reviewer/compiler)

Fixed during review:

1. mDNS name reader: the rule "pointer target < pointer position" alone does not prevent re-entering the current label run (`01 'a' C0 00` would loop until the jump cap). Rule changed to "target < start of current label run" (strictly decreasing); docs, spec and tests (own-run and mutual-loop cases) updated. Previously termination relied only on the 16-jump cap.
2. mDNS `RData` derived `Debug` printed raw bytes of unknown records; replaced by a manual `Debug` printing lengths for `Other`/TXT and redacted names.
3. SSDP tests/helpers: mixed-type byte-string array literals (`[&b".."[..], b".."]`) replaced by explicitly typed `[&[u8]; N]` arrays to avoid relying on array-element coercion.
4. NTP: `rest == [0, 0, 0, 0]` made `[0u8; 4]`; Debug-redaction test assertions made specific (`"85, 85"`); test helper constant visibility; root-distance comment; `ControlHeader::is_write_like` extended to opcode 9 (save configuration) and documented as to-verify.
5. NTP era test: initial expectation for `Timestamp::ZERO.to_unix_seconds_near(0)` was wrong (2036 is closer to 1970 than 1900); corrected to 2 085 978 496 and a 1950-reference case added.
6. NTP spec API sketch aligned with code (`Report::measurement: Option<Measurement>`; finding names `PrivateMessage`/`Monlist`/`ControlMessage`/`ControlWriteRequest`); removed an unverified RFC number from design notes.
7. Earlier fixes (before this pass): mDNS `Message` manual `Debug`; example datagram offsets recomputed; closure with explicit reference return type replaced by a helper fn; SSDP `KnownHeader::ALL` iteration; test byte counts.

Checked: no `unwrap`/`expect`/`panic!`/input-indexed `[]` outside `#[cfg(test)]`; checked/saturating/`i128` arithmetic with bounds noted in design docs; all loops bounded (input length, jump caps, `MAX_EXTENSION_FIELDS`, header caps); no recursion; MSRV 1.81 APIs only (`first_chunk` 1.77, `is_some_and`/`is_ok_and` 1.70, let-else 1.65, `core::error::Error` 1.81); `[CONST; N]` for non-`Copy` `Option` arrays; disjoint-field borrows in inventories; README/example/test names match the public API; every public item documented.

## Unresolved issues / assumptions

- Nothing compiled: residual type-inference or borrow-check errors are possible. Highest-risk spots: `&mut dyn FnMut` reborrows across helper calls, `if let` mutable borrows followed by table scans in both inventories, slice-vs-array comparisons in tests.
- SSDP: `CONFIGID.UPNP.ORG` bound 2^24−1 and UDA clause numbering are paraphrased, not verified against the UDA 2.0 text.
- NTP: mode 7 monlist request codes 20/42 and mode 6 write-like opcodes 3/5/6/8/9 come from advisories/RFC tables as paraphrased, not verified against sources.
- Spoofed goodbyes (mDNS) and byebyes (SSDP) are accepted as-is; NTP origin check is the only spoofing signal (MACs/NTS never verified).
- mDNS addresses have no per-address TTL; IPv6 `LOCATION` ranges are not classified.
- Policy defaults (mDNS RDLENGTH 1300, SSDP max-age 1800..86 400, MX 1..5, NTP offset 1 s, root distance 1 s) are crate choices documented as such.
