# reviewer-39 — parser differential review of three crates

Date: 2026-12-23. Method: reading only. No cargo, rustc, tests, examples or scripts were run; no state-changing git
commands. Every compile statement is an **estimate**.

Question: for which input does the crate report something safe, or nothing, while the real consumer behaves
insecurely?

| Crate | Compared with | Fixed |
|---|---|---|
| `embedded-sec-config-audit` | `esp-idf-kconfig` v3.15.0 | 4, and 1 new counter |
| `embedded-sec-dependency-manifest` | Cargo 1.92.0, `toml_parser`, TOML 1.0.0 | 1 |
| `embedded-sec-http-policy` | CSP3, Fetch, HTML, RFC 6797, RFC 9112, 6265bis-22, Chromium | 11 |

## embedded-sec-config-audit

Line numbers refer to `esp_kconfiglib/core.py` unless noted.

The coordinator's change (d405356) has no compile error that reading shows, and its expected test values match a
calculation by hand. It had two gaps (rows 3 and 4).

| # | Input | Old result | ESP-IDF | New result |
|---|---|---|---|---|
| 1 | `CONFIG_PASSWORD=Xk29fjslwoq8` | `Str`, passes `Secret` | string options need quotes; the line is ignored and the default used (1507-1517, 8701) | `Unquoted`, `TypeMismatch` |
| 2 | `CONFIG_N=010` | `Int(10)` | keeps the text (5094) and writes `#define CONFIG_N 010` (1752-1755), which is 8 in C | `Unquoted`, `TypeMismatch` |
| 3 | `CONFIG_SECURE_BOOT=y`, then `  # CONFIG_SECURE_BOOT is not set` | comment, option stays on | `kconfgen` strips each line of `sdkconfig.defaults` (`kconfgen/core.py` 565-577) and unsets it | `IndentedAssignment` |
| 4 | marker of the deprecated block with a no-break space behind it | marker missed, block replaces live values | `line.strip()` removes it (1417-1424) | marker found |
| 5 | choice member `=y`, later `is not set` | last one wins, no sign of it | member stays selected (`set_value` 5588, selection 6581) | still last wins, counted in `SdkconfigStats::repeated` |

**Open** (all need the Kconfig files; now in the README): hex options written without `0x`; `0x` values for int
options; range and visibility; choices with two members set; `# default:` lines (1412-1415); renamed and inverted
options outside the deprecated block. A rule set with the option types would be needed to close them.

**Extra findings or errors only:** inline comments behind unquoted values (7831), empty assignments in
`sdkconfig.defaults`, `yes` for a bool option, byte order mark, text that is not UTF-8.

API: new variant `ConfigValue::Unquoted` (the enum is `#[non_exhaustive]`), new field `SdkconfigStats::repeated`. No
other crate in the repository depends on this one.

Compile confidence (estimate): high.

## embedded-sec-dependency-manifest

- **Fixed:** `[root]` with `name`, `version` and for example `source = "git+https://..."`. Old: ignored section, so the
  package was missing from the audit without an error. Cargo inserts it as the first package in every lockfile version
  (`encode.rs` 166-172, `lockfile.rs` 23-27). New: read as a package.
- **Checked, no hidden package or changed value:** bare CR, comments, quoted and dotted keys, inline tables, literal and
  multi-line strings, escapes, nested arrays, integer forms, lockfile version 5, case of source kinds, `[package]`,
  `[[root]]`, `[metadata]` checksums.
- **Open:** a package without `source` is read as local. Cargo drops the entry if no such path dependency exists and
  resolves it again. `LockPolicy::DEFAULT` does not report local packages. The README now recommends
  `with_report_local(true)` and `--locked`. A different default would be a policy decision.
- **Accepted here, rejected by Cargo:** missing commas in arrays, form feed, control characters in comments, `04`.
  **Rejected here, accepted by Cargo:** byte order mark and all TOML syntax outside the subset.

`src/spdx.rs` was not part of this review.

Compile confidence (estimate): high.

## embedded-sec-http-policy

| # | Input | Old result | Browser | New result |
|---|---|---|---|---|
| 1 | `X-Frame-Options: DENY` with `frame-ancestors *` | protected | ignores `X-Frame-Options`, any site may frame (CSP3 §6.4.2.2, HTML §7.7) | `ClickjackingProtectionMissing` |
| 2 | `script-src 'nonce-' 'unsafe-inline'` | inline blocked | ignores the malformed nonce, allows inline (CSP3 §2.3.1, §6.7.3.2) | `CspUnsafeInline` |
| 3 | `script-src 'self' é` | restricts scripts | skips the directive (CSP3 §2.2.1) | `CspNoScriptRestriction` |
| 4 | `script-src https://*`, `*:443`, `wss:` | no finding | matches any host (CSP3 §6.7.2.8, §6.7.2.9) | `CspWildcardScriptSource` |
| 5 | `max-age=31536000; includeSubDomains=true` | valid | ignores the field (RFC 6797 §6.1; `http_security_headers.cc` 105-107) | `HstsInvalid` |
| 6 | `foo="; max-age=31536000; "` | valid | `max-age` is quoted text, so it is missing | `HstsInvalid` |
| 7 | `Set-Cookie: value` | "ignored by user agents" only | stored (6265bis §5.6; `parsed_cookie.cc`) | also missing `Secure`, `HttpOnly` |
| 8 | `Secure=` with more than 1024 bytes | `Secure` | attribute ignored (6265bis §5.6 step 6) | not `Secure` |
| 9 | more than 32 cookie attributes | later ones dropped without a finding | applied | `CookieTooComplex` |
| 10 | `nosniff` and a form feed | accepted | Fetch strips only space, tab, CR, LF | `XContentTypeOptionsInvalid` |
| 11 | header name with leading white space | counted as a header | continuation line (RFC 9112 §5.2; `http_util.cc` 1054-1059) | not a header |

**Checked, no false negative found:** repeated and combined `X-Frame-Options`, `X-Content-Type-Options`, CORS and
Referrer-Policy values; first-header rule for HSTS; case of cookie prefixes; last-wins cookie attributes.

**Open** (README):

- `script-src-elem` and `script-src-attr` are not evaluated. `script-src 'self'; script-src-elem * 'unsafe-inline'`
  gives no script finding. This is a real false negative; a fix needs a separate evaluation of both directives.
- HSTS is not stored for hosts given as an IP address (RFC 6797 §8.1.1). Devices are often opened that way. A finding
  would need a rule on `ResponseContext::host`.
- A value over `MAX_VALUE_LEN` is skipped and not counted, so a second HSTS header is judged as the first and later
  cookie ordinals shift. Only `OversizedHeader` (Info) shows it.
- Public suffixes are not known, so `Domain=co.uk` is not "too broad" (documented before).

**Extra finding only:** `'strict-dynamic'` also disables `'unsafe-inline'`; the crate still reports it.

API: new `HstsError::MalformedDirective`, `FindingKind::CookieTooComplex`, field `restricts_framing` in
`PolicyAssessment` and `CspSummary`; all these types are `#[non_exhaustive]`. `parse_set_cookie` now returns `Ok` with
an empty name for `value` and `=value`.

Compile confidence (estimate): high.

## Not verified

- Only Chromium's source was read, not that of other browsers.
- Kconfig behaviour comes from v3.15.0 only; other versions may differ.
