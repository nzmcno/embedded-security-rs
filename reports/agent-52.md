# Report agent-52 — suit-manifest-inspect

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only
owned paths were written; downloads went to the session scratchpad.

## Decision

| Capability | Decision | Output |
|---|---|---|
| suit-manifest-inspect (P2) | CREATE `embedded-sec-suit-manifest-inspect` | crate, `specifications/suit-manifest-inspect.md`, `tasks/suit-manifest-inspect.md` |

`dress-up` 0.1.1 is the closest crate. It compares the manifest digest, passes authentication blocks to a callback and
executes command sequences through hooks. It does not list commands or parameters to the caller, reports one error
instead of findings, says nothing about COSE algorithms, and does not support severable members. It does not cover the
capability. `suit_validator` verifies, `taylor` writes and `brody` signs. The table is in the specification.

## Sources read

- draft-ietf-suit-manifest-38; for the key change of `suit-install` also revisions 16, 20, 25, 28 to 34.
  Trust-domains-12, update-management-17, firmware-encryption-26. RFC 9052, RFC 9124, RFC 9864 (parts).
- IANA COSE algorithms (CSV of 2026-12-23), compared with the table in `names.rs`.
- IETF Trust list of code components, version 3.0.
- Published source of `dress-up` (GitHub snapshot, commit unknown), `suit_validator`, `taylor`, `brody`, `manny`.

## Checks with system tools

- `shasum -a 256` over the byte string **with** its header gives the digests the draft states for Example 0 and for the
  severed install and text of Example 2; for Example 0 the content without the header does not.
- `shasum` gave the digest in the hand-written fixture; its lengths were counted with `grep` and `wc`.
- Codes and severities in `finding.rs`, the specification and the README were compared with `grep` and `diff`: 62, equal.
- Early in the research `python3 -I -c` one-liners printed fields of downloaded JSON. No script of the repository ran.

## Decisions the task left open

- Structure and limits are errors, everything else is a finding. After an error nothing is judged.
- The first of duplicate keys counts, and the finding is High.
- A fetch without a certain later check is `FETCH-UNCHECKED` or, if a branch, soft failure, hidden command or copy is
  involved, `FETCH-CHECK-UNKNOWN`.
- Members without a digest in the manifest are not read.
- No feature was cut. Not decoded from the start: text, CoSWID, versions, wait and encryption information.

## Static self-review

Every file was re-read for types, borrows, captures of `impl Trait`, exhaustive matches, imports and MSRV 1.81. Each
expected list in `tests/assess.rs` was traced through `flow.rs` and `assess.rs`.

Changed on the way:

1. `tests/assess.rs`, `no_components`: an array of two different closures relied on a coercion; now two calls.
2. Comparisons of an empty `Vec` with `[]` could have lacked a type; now `is_empty()`.
3. A slice of a temporary in the digest test is now a slice of a named value.
4. The example parsed the sequence number without naming the type; now `parse::<u64>()`.
5. The specification described a fourth state of `SectionState` and lacked `SUIT-ALGORITHM-NOT-INTEGER`.
6. README: a repeated key inside a map that is not decoded gives only `SUIT-KEY-ORDER`; this was not stated.
7. The size estimate of `Envelope` was too low (2 KB); now 2.5 KB on 64-bit targets.

## Unresolved issues and assumptions

- Nothing compiled. Most likely trouble spots: the `findings!` macro, `impl Iterator` return types in `envelope.rs`,
  closures that borrow `self` inside `read_map`, and the nested slices passed to `concat` in the tests.
- The drafts can still change before they become RFCs. The IANA SUIT registry page could not be read (redirect), so key
  numbers come from the drafts only.
- Not compared with another SUIT implementation. The draft's examples were not parsed with this crate.
- `dress-up`: the snapshot was not compared with the crates.io archive. The Ariel OS source tree was not searched (API
  rate limit). Negative search results are not proof of absence.
- Stack and size figures are estimates.
- The transitive licences of `sha2` were not resolved. `generic-array` is MIT only.
- Severities are my own judgement. ES256 gives a Low finding because its identifier is deprecated; some owners will find
  that noisy.

## Registry record

```json
{"id":"suit-manifest-inspect","priority":"P2","decision":"CREATE","evidence":["https://datatracker.ietf.org/doc/draft-ietf-suit-manifest/","https://crates.io/crates/dress-up","https://crates.io/crates/suit_validator","https://crates.io/crates/taylor","https://crates.io/crates/brody"],"gap":"Existing crates execute, verify, write or sign SUIT manifests; none was found that lists commands and defects of an envelope without a heap.","target":"PORTABLE_NO_STD","license_review":"PENDING","owner":"agent-52","repo":"https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-suit-manifest-inspect","dependencies":[{"name":"sha2","version":"0.10.9","license":"MIT OR Apache-2.0","optional":true}],"status":"STATIC_REVIEWED","validation":"NOT_RUN","files":32,"tests":"32 unit, 47 integration, 5 property, 1 doc test, 1 fuzz target; authored, not run"}
```

`license_review` is PENDING only because the transitive set of the optional `sha2` is not resolved.
