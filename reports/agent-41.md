# Report agent-41 — mud-policy

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git operations.
Only owned paths were written.

## Decision

| Capability | Decision | Output |
|---|---|---|
| mud-policy (P2) | CREATE `embedded-sec-mud-policy` | crate, `specifications/mud-policy.md`, `tasks/mud-policy.md` |

## Research evidence (2026-12-23)

- RFC 8520 and the used parts of RFC 8519, 6991, 7950, 7951 and 3986 were read as text; sections of RFC 3339, 4942
  and 7230 were looked up. RFC 9761 was only skimmed for the extension name.
- **The task placed the implicit rules in sections 3 and 8 of RFC 8520. They are in section 5 and Appendix A.** They
  are UDP only (ports 53 and 123) and apply after all explicit rules. DNS over TCP is not covered.
- Errata of RFC 8520 were checked. Erratum 9222 (DNS name on the Thing's own side) is "Held for Document Update" and so
  not normative; the crate marks such an entry as unusable.
- crates.io and GitHub searches found no Rust crate for MUD files. The terms are in the specification. A negative
  search is not proof of absence.
- osMUD, NIST-MUD and Cisco MUD-Manager: READMEs, licences, and a keyword search in one osMUD source file. No code
  copied.

## Main design decisions

1. Borrowed records instead of a JSON parser. The mapping table is in `docs/design.md`; the example shows JSON next to
   records. A match node that does not fit must be named with `Ace::with_unsupported_match`.
2. Three-valued matching. A definite outcome is given only if no open question could change it; otherwise
   `Undetermined` names the missing fact and the entry.
3. Outcomes are called `PermittedByFile` and `NotPermittedByFile`. The signature status is a mandatory argument, and
   the result carries a caveat unless the caller says that it verified the signature.
4. Deviations from the RFC, all towards `Undetermined`: unknown actions and unknown match nodes are not ignored.

## Static self-review

All source, test and example files were re-read for types, lifetimes, imports, exhaustive matches, const-fn bodies and
MSRV 1.81. Expected outcomes and findings in the tests were traced by hand against the code. Finding codes and
severities in the README, the specification and the code were compared. The licence files are identical to those in the
repository root.

Fixed on the way:

- `tests/evaluation.rs`: a helper returned an outcome that borrowed from a local list; it now leaks the list.
- `tests/properties.rs`: an untyped `1 << flip` combined with `u128` might not have been inferred.
- `tests/analysis.rs`: comparisons with an empty array replaced by `is_empty`.
- `src/evaluate.rs`: simplified handling of unsupported actions.
- The specification said the resolver is asked last of all criteria; it is asked after the criteria on the packet.

There is no `unwrap`, `expect`, `panic!` or unchecked indexing in library paths.

## Unresolved issues and assumptions

- Nothing compiled or executed. Most likely trouble spots: closures with borrowed return values in tests, coercion of
  `&&str` in finding constructors, rustfmt differences (some lines exceed 100 columns).
- The reference model in `tests/properties.rs` is independent in code but written by the same author, so a shared
  misreading of the RFC would not show.
- The limits (64 lists, 64 references per direction, 256 entries) are this crate's choice, not from the RFC.
- The order of several lists in one policy is undefined in YANG. Evaluation uses the given order; MUD-017 reports lists
  that contradict each other.
- An unknown flow direction is always undetermined, even if both policies would agree.
- Binding the MUD URL to the device, verifying the signature and cache expiry stay with the caller.
- MUD-010, 011, 013, 019, 029 and 030 are this crate's own criteria.
