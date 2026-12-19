# Design

## Problem

In-place removal or pseudonymisation of identifiers and payloads in captured
frames on `no_std` targets, with a report of what changed. See
`../../../specifications/capture-redaction.md`.

## Non-goals

Prefix-preserving anonymisation (Crypto-PAn), payload content inspection,
TCP/UDP checksum recomputation, length field rewriting, capture file framing,
re-identification.

## Evidence of gap (links, date checked)

Checked 2026-12-19 (details in the specification): `pcap-anon` 0.1.1 (host CLI,
clap/getrandom, MSRV 1.88), `crypto-pan` 0.1.0 (IP mapping only, MSRV 1.89),
`etherparse` (parser, not a redaction policy engine), `scrump-format-pcap`
0.2.1 (host file scrubber). Absence of a better fit is not proven.

Decision: CREATE.

## Public API

| Item | Purpose |
|---|---|
| `RedactionPolicy` + `MacAction`, `IpAction`, `PayloadAction`, `FallbackAction` | caller configuration; presets `strict`, `network_prefixes`, `pseudonymous` |
| `Redactor<'k>` | `new`, `with_key` (feature), `ethernet`, `ieee80211`, `radiotap`, `raw_ip`, `policy` |
| `RedactionReport`, `Unparsed` (`#[non_exhaustive]`), `Layer`, `UnparsedReason` | counts and the first unparsed location |
| `PseudonymKey`, `KEY_LEN` | 32-byte key, zeroized on drop, redacted `Debug` (feature) |
| `ipv4_header_checksum` | RFC 1071 helper |
| `MAX_VLAN_TAGS`, `MAX_IPV6_EXTENSION_HEADERS` | documented walk bounds |

## Input/output formats

Input: one frame per call. Output: same buffer, valid prefix
`frame[..report.new_len]`.

Walk order: radiotap → 802.11 (mgmt/control/data; data with RFC 1042 LLC/SNAP)
→ EtherType dispatch; or Ethernet II → ≤2 VLAN tags → EtherType dispatch.
EtherType dispatch: IPv4 (addresses, options zeroed when masking, checksum),
IPv6 (addresses, Hop-by-Hop and first-Fragment headers), ARP for
Ethernet/IPv4. IP protocol dispatch: TCP (Data Offset), UDP (8 bytes, optional
checksum zeroing over IPv4). Everything after the last recognised header is
"payload"; everything the walker refuses is "unparsed".

## Invariants

- `new_len <= frame.len()`; no panics (all access via `get`/`get_mut` and
  fixed-size header copies; offsets via `saturating_add`).
- Address fields are masked only when fully present.
- An incomplete header is handled entirely by the fallback (offset = start of
  that header), so a truncated header never leaks partial fields under
  `Truncate`/`Zero`/`Drop`.
- Unparsed bytes never follow `PayloadAction::Keep`.
- `unparsed` is set at most once (the walk ends there).
- The strict policy is idempotent (property test).

## Resource limits (estimates)

See README. Header walking is O(1) per layer with constant loop bounds; zeroing
is O(frame length).

## Error model

No `Result`: redaction always produces output. Problems are reported as
`Unparsed { layer, reason, offset }`. `ipv4_header_checksum` returns `Option`.

## Dependencies and features

Default build: zero dependencies. `pseudonymize`: `hmac` 0.12 + `sha2` 0.10
(digest 0.10 family, Rust 1.81-compatible per the repository MSRV rule) and
`zeroize` `>=1.6, <1.9`. API used: `hmac::Mac::new_from_slice`,
`Mac::update`, `Mac::finalize`, `CtOutput::into_bytes` (verified against local
`digest-0.10.7/src/mac.rs`). No dependency on other packages in this repository;
it composes with `embedded-sec-capture-records` by the caller writing
`&frame[..new_len]` with the original length.

`Redactor` holds `Option<&PseudonymKey>`; without the feature `PseudonymKey` is
a private uninhabited enum, so the keyed path is statically absent and
`Pseudonymize` actions fall back to zeroing.

## Threat model

See the specification. Key points: adversarial frames cannot cause panics or
unbounded work; unknown content is never kept; IPv4 options, ICMP quotes,
fragments, IPv6 routing/destination options and A-MSDU subframes are treated
conservatively; `Debug` of keys never prints key bytes; reports contain no frame
bytes. Residual risks: payload identifiers under `Keep`, fingerprintable header
fields, key compromise enabling enumeration of pseudonyms.

## Open questions

- Should Destination Options be walked (with Home Address option masking)
  instead of falling back?
- Optional TCP/UDP checksum recomputation for IPv6 when payload is kept?
- Optional radiotap field stripping (vendor namespaces)?
- A Crypto-PAn bridge feature once an MSRV-compatible implementation exists.
