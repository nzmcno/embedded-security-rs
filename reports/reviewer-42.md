# Report reviewer-42 — independent static review of mud-policy

Date: 2026-12-23. Package: `crates/embedded-sec-mud-policy`, `specifications/mud-policy.md`. Author: agent-41.

**Nothing was compiled, run or tested.** No script, no state-changing git command. Files were changed only in the package,
its specification and this report.

## Result

- Compile errors found: **0**.
- Behaviour errors fixed: **3** in the code, **1** in the JSON mapping (documentation that decides correctness).
- Confidence that it compiles: **high** (estimate, not a compilation result).

## Fixed

Names of functions are given because the line numbers moved.

| Place | Issue | Fix |
|---|---|---|
| `src/text.rs`, `https_authority` | Accepted authorities that are not valid (`[b1.example.com`, `b1.example.com:x`, `2001:db8::1`, port 65536) and percent-encoded hosts. The URL standard used by browsers decodes `%2e`, a parser that follows RFC 3986 does not, so `same-manufacturer` could be asked for another host than the one that serves the file | New `is_host_and_port`; such a URL gives MUD-003 and `Reason::MudUrlAuthority`. 14 test cases |
| `src/analysis.rs`, `is_limited_service` | "Accept everything" was only a warning if written as no ports or 0 to 65535. Ports 1 to 65535, `neq 0` or `gte 1` reduced it to a hint | A criterion that more than half of all ports satisfy is no limit. New `PortMatch::count`, with test |
| `src/analysis.rs`, `check_direction` | 0.0.0.0/1 plus 128.0.0.0/1, or 2000::/3, gave no MUD-029 or MUD-030 at all | Prefixes of at most 3 bits count as any peer. Multicast, link-local and unique local prefixes are longer. Tests |
| `src/analysis.rs`, `check_entry` | MUD-027 missed addresses in `src-dnsname`, `dst-dnsname` and `manufacturer`. Their type `inet:host` allows an address | `uses_ip_address`, with tests |
| `docs/design.md`, mapping table | See below | Table completed |
| `src/finding.rs` | MUD-017 said "contradicts", but overlap is not examined. MUD-010 said "not an https url" also for an https URL with user information | Wording |
| `src/resolve.rs` | Not said: a `ClassEntry` with only IPv4 addresses makes every IPv6 address a definite non-member; a DNS name can be an address | Documented |

### Mapping from JSON

A caller who followed the old table literally could build a wrong entry in these cases:

- `"tcp": {}`. In YANG an empty container is the same as none (RFC 7950 section 7.5.1), and RFC 8519 section 4.1 says "any
  packet will match that container". The crate documented the opposite: restricted to TCP. For a drop entry this gives a
  definite "permitted" where the literal reading drops. The record keeps its meaning; the mapping now sends an empty
  container to `with_unsupported_match`, unless both readings agree.
- `ipv4` and `ipv6`, or `tcp` and `udp`, in one entry: the record holds one, the other was lost.
- `lower-port` without `upper-port`, `operator` without `port`, an unknown operator or direction (`None` could be taken as
  "no criterion").
- `null` or `true` instead of `[null]`; `mud`, `dst-dnsname` or `direction-initiated` without the module prefix.
- An augmentation of an `ace` outside `matches` was in the group "may be ignored".
- A missing `forwarding`, and a policy that uses `acls` (the name in the tree diagram of RFC 8520) in place of
  `access-lists`, had no instruction. The second looked like an empty policy.

Duplicate keys were already to be rejected.

## Compared with the RFCs, found correct

- Source and destination: from the device, the peer is the destination; to the device, the source. Section 8.2, the
  examples and Appendix A agree.
- Abstractions in one entry are ANDed (section 2.1). Entries are tried in order, the first match decides (RFC 8519
  section 3). Default deny (section 5). `reject` as `drop` (section 2, MAY). An entry without `matches` matches everything.
- Defaults: UDP only, remote port 53 and 123, both directions, both IP versions, after all explicit entries. The author's
  correction of the task (section 5 and Appendix A) is right.
- `cache-validity` 1 to 168, default 48, recommended at least 24. `systeminfo` 60 characters. Date pattern as in RFC 6991.
- Errata of RFC 8520: 5664, 5702, 6295, 7173, 7819 (verified), 8898 (reported), 9222 (held for document update). Only 9222
  concerns evaluation; the author describes it correctly. Errata of RFC 8519 change nothing here; 5908 and 8350 support the
  author's reading of `type` per list and of ranges without operator.

### Example files, by hand

| File | Flow | Crate |
|---|---|---|
| Section 9 | IPv6, TCP 443, peer is `test.example.com`, opened by the Thing, either direction | permitted |
| | the same, opened by the peer | not listed |
| | the same, opener or name unknown | undetermined |
| | IPv4, UDP or another port | not listed |
| Appendix A | DNS and NTP entries, eight in all | equal to `default_entry` |
| Appendix B | as section 9; the extension gives MUD-012 | as section 9 |

Findings for section 9: only MUD-009, as the author says.

## "Definite holds for every value of the unknown facts"

I found no counterexample. An entry that may match is recorded with its effect; an unknown effect, a missing or an
ambiguous list is recorded with both. A result is final only if nothing with the opposite effect is recorded. Repeated
references record the same again. The default entries go through the same path. `ClassTable` answers `NotMember` only if the
class has an entry; a different spelling of an authority or URI gives `Unknown`.

Limits of the statement, now documented: it takes the order of the lists as given, and it is one-sided. Two entries that
depend on the same unresolved class can give `Undetermined` although every answer leads to the same result.

## Compile risks named by the author

- `&&str` with field shorthand: struct fields are coercion sites, also in shorthand form. Correct.
- `report: &mut impl FnMut` called and passed on: allowed, the reference is reborrowed. Correct.
- Test helpers: `Box::leak` gives the lifetime that `check` needs. Correct.
- Const functions, from the Rust 1.81 documentation: `to_ipv4_mapped` const since 1.75, `from_bits` and `to_bits` since
  1.80, `is_ipv4` since 1.50. Correct.
- proptest 1.12.0 (local copy): `TestCaseError` is in the prelude, `[bool; 5]` implements `Arbitrary`, string strategies
  need only the feature `std`. Correct.

No panic, unchecked index or unbounded loop on input was found in library code.

## Open

1. Three readings of unclear text, now marked in the specification: a typed list with an empty entry applies only to its IP
   version; `direction-initiated` is a match and not a final drop ("MUST be dropped" in section 4.8); empty containers. The
   reference model in `tests/properties.rs` shares them, so it cannot confirm them.
2. The thresholds of MUD-029 and MUD-030 (3 bits, half of all ports) are my choice. Entries split further are not
   recognised. A limit to the Thing's own ephemeral ports still counts as a limit.
3. MUD-014 misses a policy whose lists have no entries. Duplicate entry names and invalid host names are not reported.
4. An empty `mud-url` with `my-controller` gives the reason `EmptyName`, which points at the wrong place. The outcome is
   right.
5. Some lines exceed 100 columns; rustfmt will change them.
6. The table of other implementations and the searches for existing crates were not repeated.
