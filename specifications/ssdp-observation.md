# Specification: embedded-sec-ssdp-observation

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED (later STATIC_REVIEWED, see `reports/agent-12.md`) |
| Validation | NOT_RUN |
| Owner | agent-12 |

## Problem

SSDP (UPnP Device Architecture 2.0, clause 1 "Discovery") carries HTTP-like
messages over UDP (HTTPU/HTTPMU): `NOTIFY * HTTP/1.1` advertisements
(`ssdp:alive`, `ssdp:byebye`, `ssdp:update`), `M-SEARCH * HTTP/1.1` searches and
`HTTP/1.1 200 OK` search responses. A defensive sensor that is given these
datagrams needs (a) a bounded, allocation-free parser, (b) validation findings
(missing mandatory headers per message type, wrong `MAN`, `MX` out of 1..=5,
`max-age` outside policy, malformed `USN`, duplicate headers, `LOCATION` that is
not http/https, too long, or an IPv4 literal outside private/loopback/link-local
ranges), and (c) a bounded device inventory keyed by `USN` with `max-age` expiry
and `ssdp:byebye` removal.

## Non-goals

- Sending M-SEARCH, answering searches, subscribing (GENA), fetching the
  `LOCATION` description document. URLs are kept as bytes and never fetched.
- Full HTTP/1.1 semantics (chunked bodies, obs-fold, transfer coding).
- Hostname resolution, IPv6 literal range classification (reported as "not
  checked"), deciding whether a public `LOCATION` is acceptable (the caller's
  policy flag decides).

## Evidence of gap

Checked 2026-12-19 via the crates.io API (`q=ssdp`, `q=upnp`), crates.io
dependency listings and docs.rs source view (no build, no execution).

| Crate | Version | URL | License | no_std evidence | What is missing |
|---|---|---|---|---|---|
| `cotton-ssdp` | 0.1.0 | https://crates.io/crates/cotton-ssdp | CC0-1.0 | `no_std` attribute present in lib.rs source view; depends on `cotton-netif`, `slotmap` | SSDP engine (search/advertise); no validation findings or policy |
| `ssdp-client` | 2.1.0 | https://crates.io/crates/ssdp-client | MIT/Apache-2.0 | async client (tokio ecosystem) | Active search client; std |
| `ssdp` | 0.7.0 | https://crates.io/crates/ssdp | (not checked) | std, async abstraction | Active discovery |
| `httparse` | 1.10.1 | https://crates.io/crates/httparse | MIT OR Apache-2.0 | `cfg_attr(not(feature = "std"), no_std)` on line 1 of lib.rs (local registry source, 2026-12-19) | Generic HTTP/1.x parser: no per-line length limit, no duplicate detection, no SSDP semantics |

Evidence URLs: https://crates.io/api/v1/crates?q=ssdp, https://crates.io/api/v1/crates?q=upnp,
https://crates.io/api/v1/crates/cotton-ssdp/0.1.0/dependencies,
https://docs.rs/crate/cotton-ssdp/0.1.0/source/src/lib.rs.
Negative search results are not proof that no suitable crate exists.

Decision: CREATE. A ~150-line bounded line parser is simpler to audit than
adapting `httparse` (which would still need SSDP-specific post-processing and
line limits). No runtime dependencies.

## Public API (sketch)

```rust,ignore
let msg: SsdpMessage<'_, 32> = SsdpMessage::parse(bytes, &ParseLimits::new())?;
msg.kind();                         // Notify / MSearch / Response{status} / OtherRequest
msg.get(KnownHeader::Usn);          // first occurrence, case-insensitive
let report = validate(&msg, &SsdpPolicy::new(), |finding| { /* sink */ });
let mut inv: DeviceInventory<16> = DeviceInventory::new();
inv.observe(&msg, now_ms);          // Inserted / Refreshed / Removed / Ignored / ...
inv.expire(now_ms);
```

Field helpers: `parse_max_age`, `parse_nts`, `parse_usn`, `parse_location`,
`classify_ipv4`, `parse_decimal_u32`, `server_has_upnp_token`.

## Input/output formats

- Input: one UDP payload as `&[u8]`, caller time `now_ms: u64`.
- Output: `SsdpMessage<'a, H>` with borrowed header views (`H` header slots),
  `Finding` values passed to a closure, inventory entries with bounded copies.

## Invariants

- Lines end in LF with optional preceding CR; lines longer than
  `ParseLimits::max_line_len` → `Error::LineTooLong`.
- More than `min(H, max_headers)` headers → `Error::TooManyHeaders`.
- Header names are HTTP tokens; values have surrounding SP/HT trimmed.
- Continuation lines (obs-fold) are rejected (`Error::ObsoleteLineFolding`).
- Bytes after the empty line are counted as body, never interpreted.
- Inventory never exceeds `N` devices.

## Resource limits

- `SsdpMessage<'a, H>`: `H × 32 B` (+ ~48 B) on 32-bit targets (estimate).
- `DeviceInventory<N>`: `N × ~400 B` (estimate). Caps: USN 128 B, LOCATION 160 B,
  SERVER 64 B (truncated, flagged).
- Default limits: message ≤ 4096 B, line ≤ 1024 B, headers ≤ 32.

## Error model

`Error`: `Empty`, `MessageTooLong`, `LineTooLong`, `TooManyHeaders`,
`MalformedStartLine`, `MalformedHeader`, `ObsoleteLineFolding`. Field helpers
return `FieldError`. Validation problems are findings, not errors.

## Dependencies / features

None at runtime. `alloc`, `std` reserved. Dev: `proptest`.

## Licensing rationale

Independently authored from the public UPnP Device Architecture 2.0 document
(clause 1, paraphrased), RFC 9112 (message syntax), RFC 1918, RFC 3927, RFC 1122
(loopback), RFC 4122 (UUID text form). MIT OR Apache-2.0.

## Threat model

Adversarial datagrams: huge lines, thousands of headers, duplicate headers,
`LOCATION` pointing to arbitrary hosts (SSRF-style risk for consumers that fetch
it — this package never fetches), spoofed `ssdp:byebye` removing inventory
entries (documented limitation; byebye is accepted as-is), USN floods (bounded
table, `Full` outcome). `Debug` for header values is redacted.

## Synthetic examples

`NOTIFY` alive from `uuid:00000000-0000-4000-8000-000000000001` with
`LOCATION: http://192.168.1.20:8080/desc.xml` (RFC 1918), and a variant pointing
to `http://203.0.113.5/desc.xml` (TEST-NET-3, flagged as non-private).

## Acceptance cases

1. Valid alive NOTIFY: no findings; inventory inserts with max-age expiry.
2. Byebye removes the entry; unknown USN byebye → `Ignored`.
3. M-SEARCH with `MAN: ssdp:discover` (unquoted) → `ManInvalid`; MX 0 and 6 → `MxOutOfRange`; 1 and 5 OK.
4. Missing `USN` in a response → `MissingHeader(Usn)`.
5. Duplicate `CACHE-CONTROL` → `DuplicateHeader`.
6. LOCATION `ftp://…` → `LocationBadScheme`; public IPv4 literal → `LocationNonPrivate`; too long → `LocationTooLong`.
7. USN `foo` → `UsnMalformed`.
8. Line of `max_line_len + 1` → `LineTooLong`; exactly `max_line_len` OK.
9. `H + 1` headers → `TooManyHeaders`.
10. Random bytes never panic (proptest, fuzz).

## Validation status

NOT_RUN.
