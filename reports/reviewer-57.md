# reviewer-57: embedded-sec-suit-manifest-inspect

Date: 2026-12-23. Independent static review by reading. **Nothing was compiled, run or tested.**

Read: the whole crate, its specification, `reports/agent-52.md`; draft-ietf-suit-manifest-38, trust-domains-12,
update-management-17, firmware-encryption-26 (relevant parts); IANA COSE algorithms (CSV); parts of RFC 8230, 8812,
9052, 9053, 9864, 9964. Text tools and `shasum` were used on the documents and on the bytes of the fixture.

## Errors fixed

| Place | Error | Fix |
|---|---|---|
| `src/auth.rs` `read_block` | Length of signature and MAC was dropped; length 0 gave no finding | `Authenticator::signature_len`, `length_fits`, `Algorithm::length_fits`; `SUIT-AUTH-LENGTH` (High); tests |
| `src/assess.rs` `blocks` | Only blocks with unknown tags: Medium | additionally `SUIT-AUTH-NO-KNOWN-BLOCK` (High); test |
| `src/flow.rs` `apply` | Invoke without any check at boot: no finding. A check after the invoke cleared the fetch mark | `SUIT-INVOKE-UNVERIFIED` (Medium); the mark stays; tests |
| `src/envelope.rs` `read_sections`, `src/flow.rs` | Shared sequence walked once | walked again before each sequence, state only; tests in both directions |
| `src/flow.rs` `walk` | An unchecked fetch in uninstall was dropped | kept; test |
| `src/flow.rs`, copy-params | Copied soft failure or strict order was ignored, unknown parameters not reported | unsafe value assumed, reported; tests |
| `src/flow.rs` `require_parameter` | Silent for an unknown target, even if the parameter is set nowhere | reported; test |
| `src/flow.rs` | Copy source beyond the component list | `SUIT-COMPONENT-INDEX-RANGE`; test |
| `src/assess.rs` `fields` | Validate that is empty or checks nothing: no finding | `SUIT-NO-VALIDATE`; test |
| `src/envelope.rs` `Manifest::read` | Key 6 (set-version) accepted any type | must be a byte string; test |
| `src/finding.rs` | A digest with an extension element avoids the mismatch and was Info | Medium; test |
| `src/digest.rs`, `src/auth.rs` | `Debug` printed digest and signed bytes; in a damaged input they can be other data | lengths only; test |
| `THIRD_PARTY_NOTICES.md` | Transitive crates of `sha2` missing | table, see below |

65 codes, at most 90 findings, `MAX_FINDINGS` 91. README, design, specification, changelog and counts follow.
Tests: 34 unit, 53 integration, 5 properties, 1 documentation test.

## Answers to the points of the task

1. Besides the fixes: a check only in a try-each gives `FETCH-CHECK-UNKNOWN`; a check in an earlier section, or on
   another component after a second set-component-index, gives `FETCH-UNCHECKED` (tests added); parameters set too late
   give `PARAMETER-NOT-SET`. A digest that is overridden elsewhere gives nothing: documented.
2. It was wrong in both directions. A fetch in the shared sequence looked checked although it runs again; an image match
   there was ignored, so the answer was "missing" instead of "unknown". Soft failure is scoped per sequence, correct.
   `Section::ALL` is the order of the procedures.
3. All numbers, types and required parameters agree, also the digest statement (byte string with its header) and the COSE
   table. RS1 is "Deprecated" in the registry; the crate deliberately calls it weak.
4. `cbor.rs`: no error found. Repeated scans are bounded by the limits. Repeating the shared sequence adds at most seven walks.
5. Only the two `Debug` implementations above. The digest bytes were documented before, as harmless.
6. No compile error found in the macro, the iterators, the closures or the slices.
7. The table of `embedded-sec-artifact-digest` applies without its `subtle` and `sha1` rows: same version, no default
   features. Manifests and licence files of `sha2` and its nine transitive crates were taken from the crates.io archives and
   compared: the MIT texts are identical to ours; the Apache texts too, except that `typenum` fills in the copyright line and
   `libc` leaves out the appendix. **The licence review of this expected set is finished.** The set is not a resolved lock
   file; `cargo tree` has to confirm it.

## Open

1. Not reported, in the README: a parameter set twice with different values; one set only in an update sequence but needed at
   boot; a component listed twice; an image digest with extension elements.
2. `SUIT-INVOKE-UNVERIFIED` ignores component and bypasses. The three examples of trust-domains-12 give it (no validate).
3. trust-domains-12 §8.1 puts set-parameters into the shared sequence, the CDDL forbids it. Noted in the specification.
4. Size estimates in the README were not computed again.
5. `registry/` and `tasks/suit-manifest-inspect.md` still have 62 codes, 32 unit and 47 integration tests.
6. Severities are judgement.

## Compile confidence

High, about 90 %. This is an estimate from reading, not a compilation result.
