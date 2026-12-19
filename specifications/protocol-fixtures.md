# Specification: protocol-fixtures (research decision, no package)

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | RESEARCH → not yet justified (YAGNI); no package |
| Target | HOST_ONLY (would be a dev-dependency only) |
| Status | STATIC_REVIEWED (research only) |
| Validation | NOT_RUN |
| Owner | agent-23 |
| Date checked | 2026-12-19 |

## Question

Do the packages in `crates/` duplicate synthetic frame/fixture builders enough to justify
a shared `embedded-sec-protocol-fixtures` development crate?

## Evidence (read-only survey of `crates/*/tests` and test modules on 2026-12-19)

Packages are being authored concurrently, so several `tests/` directories were still
empty at survey time. Builders found:

| Package | Fixture helpers | Protocol |
|---|---|---|
| embedded-sec-dns-observation (`tests/messages.rs`) | `header(flags, qd, an, ns, ar)`, `push_question`, `push_a_answer`, `good_response` | DNS (RFC 1035) |
| embedded-sec-certificate-summary (`tests/common/mod.rs`) | `len_bytes`, `tlv`, `seq`, `oid`, `utc`, `gen_time`, `alg`, `name_cn`, `rsa_spki`, `ec_spki`, `extension`, `basic_constraints`, `san_dns`, certificate builder | DER / X.509 |
| embedded-sec-network-flow-summary (`tests/etherparse_bridge.rs`) | `const` byte arrays `IPV4_TCP_SYN`, `IPV6_UDP`, `ARP_REQUEST` | Ethernet/IP/ARP |
| embedded-sec-wifi-ie-analysis (`tests/validation.rs`) | `const BEACON: [u8; 57]` synthetic IE region | 802.11 IEs |
| embedded-sec-modbus-observation (`src/rtu.rs` test module) | `frame(buf, address, pdu) -> usize` | Modbus RTU |

Observations:

1. Every builder is protocol-specific; no two packages build the same protocol, so there
   is no literal duplication yet. The only plausible future overlaps are DER (certificate-summary
   ↔ tls-policy) and Ethernet/ARP frames (network-flow-summary ↔ arp-observation ↔ dhcp-observation).
2. The helpers are small (tens of lines) and use `Vec<u8>` (tests run on host).
3. The architecture standard requires each package to be splittable into its own
   repository without edits; a shared dev-dependency on a path crate would break that
   unless it were published separately.
4. Fixtures must stay synthetic (security standard); keeping them next to the test that
   explains them makes review of "is this synthetic?" easier.

## Decision

**Not justified now (YAGNI).** No package is created. Duplication of a few lines per
package is cheaper than a cross-package dev-dependency that couples independently
releasable crates.

## Revisit trigger

Create `embedded-sec-protocol-fixtures` (HOST_ONLY, dev-dependency, `publish = false`
until the others are published) only when **three or more** packages carry
near-identical builders for the same protocol (most likely Ethernet/IPv4/UDP framing or
DER TLV). It would then contain only synthetic builders with locally-administered
addresses (`02:00:00:00:00:xx`) and documentation addresses (RFC 5737 / RFC 3849).

## Validation status

NOT_RUN. Survey is a snapshot; concurrent authoring may change the picture.
