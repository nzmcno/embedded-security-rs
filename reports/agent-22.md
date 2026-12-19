# Report agent-22

Date: 2026-12-19. Capabilities: `log-normalize`, `config-audit`, `dependency-manifest` (all P1).
Validation: **NOT_RUN** for everything below. Nothing was compiled, tested or executed.
No cargo/rustc/scripts were run; research used crates.io API queries and public
specification pages only (no personal data sent).

## Research summary (crates.io API, 2026-12-19; negative search is not proof of absence)

### log-normalize — CREATE
`syslog_loose` 0.24.0 (MIT, std, jiff+nom, MSRV 1.85), `syslog_rfc5424` 0.11.1 (ISC,
std, MSRV 1.88), `syslog_proto` 0.1.0-alpha0, `rsyslog` 0.1.5 (non-standard),
`tpt-logfmt-parse` 0.3.0, `logfmt-zerocopy` 0.1.3, `logforth-logfmt` 0.2.0 (MSRV 1.91).
None is no_std + allocation-free across RFC 5424/3164/ESP-IDF/logfmt with redacting
export. Specs: RFC 5424 (§6, §6.3.3 escapes), RFC 3339 (§5.6), RFC 3164 (§4.1, heuristic),
Espressif ESP-IDF logging docs (line format, colors), Hinnant `days_from_civil`
(public domain, cited). logfmt has no formal spec (documented as such).

### config-audit — CREATE, reuse `subtle`
`nom-kconfig` 0.13.0 (Kconfig language), `kconfirm-lib` 0.9.1 (GPL-2.0-only, excluded),
`config-lib` 1.5.0 (std). No value-free, table-driven no_std rule engine found.
`subtle` 2.6.1 inspected locally: BSD-3-Clause, `#![no_std]`, default features `std`,`i128`
(disabled); requirement `2.5` per coordinator MSRV rule. ESP-IDF option names verified
against Espressif Kconfig reference v5.3 and v6.1.1 (ESP32-S3); `CONFIG_ESP_SYSTEM_MEMPROT_FEATURE`
exists only in v5.3; example rules are marked illustrative.

### dependency-manifest — CREATE
`cargo-lock` 11.1.0 (std, MSRV 1.85), `spdx` 0.13.8 (alloc, MSRV 1.85), `spdx-expression`
0.5.2, `spdx-rs` 0.5.5, `cyclonedx-bom` 0.9.0 (MSRV 1.86), `serde-json-core` 0.7.0
(MSRV 1.87), `toml` 1.2.3/`toml_parser` 1.1.7 (MSRV 1.85). None fits no_std + MSRV 1.81
+ allocation-free. Specs: TOML v1.0.0 (subset), SPDX 2.3 Annex D. CycloneDX deferred.

## Static self-review findings (fixed)

- log-normalize: `RecordTime::text` returned `&&[u8]` → `*text`; `is_print_us_ascii`
  rewritten with `matches!(b, 33..=126)` for const use; const builders switched from
  `mut self` assignment to `Self { field, ..self }`; export doc no longer claims
  "ASCII-safe" (it guarantees no raw control characters).
- config-audit: `ConfigEntry::PLACEHOLDER` typed `Self` (was `ConfigEntry<'static>`);
  derived `Debug` of `FindingBuffer` would print placeholder slots → manual impl over
  `as_slice()`; sdkconfig test used a key longer than `MAX_KEY_LEN` → fixed; removed
  `.clone()` on a Copy value; README placeholder identifier replaced; nested secret
  lists referenced from `static` rule tables changed to `const` (avoids static-reads-static
  in initializers) in example, integration test and fuzz target.
- dependency-manifest: removed a lifetime-entangled `unknown_ids` iterator in favour of
  `LicensePolicy::is_unknown_id`; unused `Value::Bool(bool)` payload removed; corrected
  expected line number in table-capacity test (20); spec API sketch updated to the
  implemented API (`Node::Leaf(LicenseLeaf)`, `accept_slash_as_or` moved to `SpdxLimits`,
  `audit_licenses` takes `&SpdxLimits`, `PackageTable::load` returns package count).
- All three: checked imports/re-exports against `lib.rs`, README/example/test names
  against the API, MSRV 1.81 (used `trim_ascii` 1.80, `split_at_mut_checked` 1.80,
  `utf8_chunks` 1.79, `core::error::Error` 1.81; no let-chains, `is_none_or`, `use<>`).

## Unresolved issues / assumptions

1. Nothing compiled: borrow/const-eval details (const-fn struct update, coercions of
   byte-string literals inside tuples/`Some(..)`, method-receiver lifetime subtyping in
   builder chains) are believed correct but unverified.
2. ESP-IDF example rules are illustrative: MEMPROT name differs in v6.x;
   `CONFIG_BOOTLOADER_LOG_LEVEL` integer mapping (0=None..5=Verbose) is assumed.
3. RFC 3164 parsing is heuristic by nature; logfmt has no formal spec.
4. `subtle` slice `ct_eq` returns early on length mismatch: secret length is not hidden.
5. Cargo.lock reader accepts only the documented subset; format-v1 lockfiles need
   `require_registry_checksum = false`. Duplicate detection is O(n²).
6. `libfuzzer-sys` license string not verified at an exact version.
7. `proptest` 1.12 has MSRV 1.88 (host dev-dependency only, accepted by coordinator).
8. CycloneDX/SPDX document parsing is future work.
