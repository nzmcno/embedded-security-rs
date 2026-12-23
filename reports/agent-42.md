# Report agent-42 — thread-dataset-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No
state-changing git commands. Only owned paths were written.

## Decision

| Capability | Decision | Output |
|---|---|---|
| thread-dataset-audit (P2) | CREATE `embedded-sec-thread-dataset-audit` | crate, `specifications/thread-dataset-audit.md`, `tasks/thread-dataset-audit.md` |

`rs-thread-meshcop` 0.1.4 is the only close candidate. It is `no_std` and redacts `Debug`, but
needs Rust 1.95 and its network stack, returns both secrets, and reports one error for every
defect. The comparison table is in the specification.

## Sources read

- OpenThread at tag `v2026.12.0` (commit `bc967cb`): dataset, TLV, key manager, timestamp, channel
  mask, name and leader code, CLI documentation, unit tests. BSD-3-Clause. Nothing copied.
- OpenThread at `thread-reference-20191113`, `-20230706` and `-20250612`, for the policy bits, the
  former built-in key and the wake-up channel.
- ot-docs, ot-br-posix and esp-idf at fixed commits, for published example values.
- Sources of `rs-thread-meshcop`, `openthread`, `openthread-sys`, `tpt-protocol-matter-thread`.
- **Not read:** the Thread specification (registration form).

## Policy bit polarity

Compared mask by mask with `key_manager.hpp:118-131` and `key_manager.cpp:83-110`, and with the same
functions in two older tags. Enabled when 1: `o` 0x80, `n` 0x40, `r` 0x20, `c` 0x10, ToBLE 0x80 of
the second byte. **Enabled when 0:** `C` 0x04, `e` 0x02, `p` 0x01, `R` 0x40 of the second byte.
`rs-thread-meshcop` decodes them the same way. Tests flip each of the 16 bits alone, in
`src/security_policy.rs` and in `tests/findings.rs`.

## Choices

- `Dataset` does not contain the secrets, only a status. There is no redacting wrapper to get wrong.
- Wrong lengths and duplicates are errors that stop the decoding. A shortened key would otherwise
  spill key bytes into reported TLV types.
- The extended length form is decoded and reported, because OpenThread refuses it.
- The two datasets of a network are not compared, since that is an equality test on secrets.
- Wake-up channel: TLV type 74, documented by OpenThread until 2026, then removed as experimental.
  Decoded if it has 3 bytes, reported as Info.

## Static self-review

Read as compiler and reviewer: imports, coercion of array elements to slices, lifetimes of the
test encoder, exhaustive matches, constant patterns, temporaries, MSRV of each library call.
proptest use was compared with the local 1.12.0 source. All 21 example secrets and the five
dataset constants in tests and example were searched for in the downloaded originals (grep) and found.

Fixes made during review:

1. `tests/properties.rs`: `prop_assert_eq!` binds its arguments with `let`, so a borrow from a
   temporary network name would not compile; the name is now bound first.
2. `tests/redaction.rs`: the search ran over many repeated texts for every damaged input. Distinct
   texts are now collected first.
3. `src/audit.rs`: the mesh-local prefix was read twice; simplified.
4. `src/dataset.rs`: explicit type for the bit in the set of seen types.
5. Citations: line numbers of two `rs-thread-meshcop` references and of the README channel mask.

## Unresolved issues / assumptions

- Nothing compiled. Least certain: type inference in test tables whose first element is
  `&[…][..]`, and comparisons of a `Vec` with an empty array literal.
- Rules are OpenThread's. The specification may differ, for example on the meaning of reserved bits.
- With damaged framing, bytes of a secret can be reported as a TLV type, length or name. Documented
  as a precondition; the API cannot exclude it.
- Severities are a judgement. OpenThread's default policy yields one Low and three Info findings.
- The list of published examples is not complete.
- A pending dataset that changes the network key with less than 300 s delay is not detected.
- `libfuzzer-sys` licence UNVERIFIED at the exact version. Licences of the compared crates are from
  their manifests or crates.io.
