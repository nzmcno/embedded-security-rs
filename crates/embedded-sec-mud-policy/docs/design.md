# Design

The full specification, with the RFC sections behind each rule, is `../../specifications/mud-policy.md` in the source
repository.

## Problem

Tell whether an observed flow is covered by what the manufacturer published about a device (RFC 8520), and whether the
published file is sound, without hiding what the file alone cannot answer.

## Non-goals

Signature verification, enforcement, download, JSON parsing, name resolution, MUD extensions, shadowing analysis.

## Evidence of gap (links, date checked)

2026-12-23: crates.io and GitHub searches for MUD, RFC 8520, `ietf-mud` and RFC 8519 found no Rust crate for MUD
files. `yang2` 0.18.1 (https://crates.io/crates/yang2) binds the C library libyang2 and could only validate the
structure. osMUD, NIST-MUD and Cisco MUD-Manager are not Rust and enforce. A negative search is not proof of absence.

## Public API

`MudFile` (`evaluate`, `analyze`), `Acl`, `Ace`, `MudMatch`, `IpMatch`, `L4Match`, `PortMatch`, `Flow`/`Transport`,
`Resolver`/`Class`/`Membership`/`ClassTable`, `Evaluation`/`Outcome`/`Reason`/`Basis`, `Finding`/`Severity`.

## Input/output formats

Records borrowed from the caller. Mapping from the JSON text (RFC 7951):

| JSON node | Record |
|---|---|
| `ietf-mud:mud` / `mud-version`, `mud-url`, `last-update`, `is-supported` | `MudFile::new`; all four are mandatory, so reject a file without them |
| `mud-signature`, `cache-validity`, `systeminfo`, `extensions` | `with_signature`, `with_cache_validity`, `with_systeminfo`, `with_extensions` |
| `from-device-policy` / `access-lists` / `access-list` / `name` | `with_from_device_policy` |
| `to-device-policy` / ... | `with_to_device_policy` |
| `ietf-access-control-list:acls` / `acl` | `Acl::new(name, type.map(AclType::from_yang), aces)` |
| `aces` / `ace`, `actions` / `forwarding` | `Ace::new(name, Action::from_yang(forwarding))`; keep the order |
| `matches` / `ietf-mud:mud` | `MudMatch`; empty nodes appear as `[null]` |
| `matches` / `ipv4`, `ipv6` | `IpMatch::new(family)`; prefixes with `str::parse::<Network>` |
| `ietf-acldns:src-dnsname`, `dst-dnsname` | `with_source_dns`, `with_destination_dns` |
| `matches` / `tcp`, `udp`, `icmp` | `L4Match` |
| `ietf-mud:direction-initiated` in `tcp` | `Direction::from_yang` |
| `source-port`, `destination-port` with `operator`, `port` | `PortMatch::from_operator`; `eq` if `operator` is missing |
| ... with `lower-port`, `upper-port` | `PortMatch::Range` |
| **any other node inside `matches`**, or a value the records cannot hold | `Ace::with_unsupported_match(node name)` |
| unknown nodes elsewhere | may be ignored; the extension should be in `extensions` |

Also reject JSON objects with duplicate keys: parsers disagree on which value counts. The `actions/logging` node has no
effect on the result.

## Design choices

- **No JSON reader.** Host tools have one. A bounded reader would need caller-provided storage for lists of lists and
  would outweigh the rest of the crate.
- **Three-valued criteria.** "No" wins over "unknown". The walk remembers the first open entry for each effect; a result
  is final only if no open entry has the opposite effect. That is why an unresolved accept before a definite accept does
  not disturb, while an unresolved drop does.
- **Undetermined, not ignored.** Cisco's MUD-Manager README says unconfigured `my-controller` statements are ignored. For
  an observer that would turn missing configuration into a wrong statement about the device.
- **Defects are not "no match".** An inverted port range or a contradiction in a drop entry would otherwise silently
  remove the protection.
- **One resolver method** with a `Class` argument instead of seven: a table or a cache can implement it directly, and the
  outcome can name the class.
- **Flows name sides, not source and destination.** The policy direction defines which is which, and the reverse
  direction differs in one field.
- **The signature status is a parameter of `evaluate`**, so that nobody gets a result without having stated it.
- **`Outcome` is exhaustive** so that callers have to handle `Undetermined`. There is deliberately no `is_permitted`.
- **Findings go to a closure**, so there is no buffer to size.

## Invariants

A definite outcome holds for every value of the unknown facts. Evaluation is deterministic for a given resolver. The
resolver only sees the peer's address, and only if the packet's own criteria do not exclude the entry.

## Resource limits (estimates)

`MAX_ACLS` 64, `MAX_REFERENCES` 64 per direction, `MAX_ACES` 256 per list. Worst case of `evaluate`: 64 references times
(64 name comparisons and 256 entry tests). `analyze` adds quadratic name comparisons within the same limits. Sizes on the
target are not measured.

## Error model

`NetworkError` and `FlowError` for construction. Evaluation and analysis cannot fail.

## Dependencies and features

None. `alloc` and `std` are reserved.

## Threat model

Hostile files: bounded work, no panics, names escaped in `Display`. Forged files and lying devices are not detected and
are stated as caveats. Wrong answers from the resolver give wrong results. `Debug` of `Flow` omits addresses.

## Open questions

- An unknown direction could be decided if both policies agree. It is left undetermined for simplicity.
- The reason names one missing fact. A visitor for all of them would help tools that collect configuration.
- Erratum 9222 to RFC 8520 (held for document update) asks to reject a file that names the Thing's own side by DNS name.
  Here only that entry is unusable, and the finding is an error. Revisit when the RFC is updated.
- A bridge that turns `embedded-sec-dns-observation` results into `DnsName` answers.
