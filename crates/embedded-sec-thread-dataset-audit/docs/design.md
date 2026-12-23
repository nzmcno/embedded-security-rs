# Design

## Problem

Find configuration problems in the operational dataset of one's own Thread network, without turning the audit tool into a source of leaked network keys. The full specification is `../../../specifications/thread-dataset-audit.md`.

## Non-goals

Commissioning, joining, key derivation, decryption, creating or editing datasets, estimating key strength, and anything that returns or compares a secret.

## Evidence of gap (links, date checked)

Checked 2026-12-23. Negative search results are not proof of absence.

| Crate | Why not reused |
|---|---|
| [`rs-thread-meshcop` 0.1.4](https://crates.io/crates/rs-thread-meshcop) | `no_std` and redacted `Debug`, but Rust 1.95, six crates of its network stack, getters for both secrets, one error for all defects, no findings |
| [`openthread` 0.5.0](https://crates.io/crates/openthread) | Rust 1.88, needs the C library, both secrets are public fields and printed by `Debug` |
| [`openthread-sys` 0.5.0](https://crates.io/crates/openthread-sys) | Raw bindings to the C library |
| [`tpt-protocol-matter-thread` 0.1.0](https://crates.io/crates/tpt-protocol-matter-thread) | Matter messages; no Thread dataset |

## Structure

| Module | Role |
|---|---|
| `source` | Bounds-checked reading of bytes or hexadecimal text, TLV framing |
| `secret` | Classifies a secret; list of published examples |
| `channel`, `name`, `timestamp`, `security_policy` | Element types |
| `dataset` | TLV sequence to `Dataset` |
| `audit` | Policy, findings, severities |
| `test_support` | Test-only encoder, shared with `tests/` and `fuzz/` through `#[path]` |

## Decisions

- **The secrets are never stored.** A redacting newtype would still carry the key around, and one derived `Debug` or one new getter would expose it. Here the parser turns the 16 bytes into a `SecretStatus` and nothing else exists that could leak. There is also nothing to zeroize.
- **Hexadecimal text is decoded on access.** Decoding into a buffer first would create another copy of both secrets.
- **No comparison, not even between two datasets.** The PSKc derives from a passphrase that a person chose. A function that tells whether a dataset contains a given PSKc, or whether two datasets share one, lets a caller try passphrases. `Dataset` has no `PartialEq` for a related reason: it would call two datasets equal that differ in their keys.
- **The report does not say which example matched.** The reader needs to know that the secret is public, not what it is.
- **Errors do not name the offending byte.** After damage to the framing, a type or length byte may be a byte of a secret. `WrongLength` therefore does not give the length, `DuplicateTlv` not the type.
- **A wrong length ends the decoding.** If a network key with length byte 14 were skipped over, its last two bytes would be read as the type and length of an unknown TLV, and be reported. OpenThread tolerates values that are too long; this crate does not.
- **Duplicates end the decoding.** OpenThread refuses them, and readers that do not may use either copy.
- **Security policy flags may be longer than known.** They grew from one byte to two in Thread 1.2, so a third byte is an Info finding, not an error.
- **The caller says whether the dataset is active or pending.** The bytes do not, and guessing from the presence of a delay timer would hide exactly the defect "pending dataset without delay timer".
- **Getters say what is enabled.** Four policy bits are inverted. Exposing bits under their names would invite mistakes, so `raw_flags` is documented as the second choice.
- **Default policy bits are Info, except `o`.** OpenThread enables native and external commissioning and old routers by default. Reporting them as defects would make every report look alarming. Reading the network key through a commissioner is Low, because few owners need it.
- **Unusual values are findings, not errors.** So all problems are reported at once. OpenThread refuses some of them outright.

## Policy bit polarity

Read from `src/core/thread/key_manager.hpp:118-131` and `key_manager.cpp:83-110` at v2026.12.0 and compared with the tags `thread-reference-20230706` and `thread-reference-20250612`: same masks, same polarity. The tag `thread-reference-20191113` has one flag byte with `o`, `n`, `r`, `c` and the beacon bit, also with the same polarity. The unit tests of OpenThread (`tests/unit/test_dataset.cpp:399-444`) give the encodings `f7 f8`, `f7 ed` and `f7 c7`, which are used as known answers.

The former beacon bit (0x08) is written as 1 by older versions and as 0 by current ones. Both are normal, so it is not reported.

## Residual exposure

With intact framing, the output depends on a secret only through its status. `tests/redaction.rs` and `tests/properties.rs` check this by comparing the output for different secrets.

With damaged framing this does not hold. Someone who can change a dataset without being able to read it, and who sees each report, could shift the framing so that key bytes land in the position of any other element, a TLV type or a length. A key TLV relabelled as a network name is shown completely, if there is no other name (`tests/redaction.rs`). A byte lost while copying can have a similar effect without intent. The API cannot prevent that, because it must report these fields. The precondition is documented in the README and in the crate documentation.

## Invariants

- No panic on any input. The input length is capped before any loop runs.
- Every TLV advances the offset by at least 2.
- `len + dropped` equals the number of findings detected; `highest_severity` covers dropped ones; at most `MAX_FINDINGS` are detected.

## Resource limits (estimates)

See the README. Of the unknown TLVs, the first 8 are described and the rest counted.

## Error model

`Error` says why a dataset cannot be decoded. The one-step audit functions convert it into `FindingKind::Undecodable`.

## Dependencies and features

No runtime dependencies. `alloc` and `std` are reserved. Dev: `proptest`. Fuzz: `libfuzzer-sys` in a separate package.

## Threat model

- Hostile dataset: bounded work, checked access, fuzzed. The name is escaped when printed.
- Leakage through logs and exports: excluded by the types and tested.
- Out of scope: an attacker who can read process memory, callers who log the input, and timing. The classification reads all bytes, but constant time is not claimed.

## Open questions

- The Thread specification was not read. It may restrict values that OpenThread accepts.
- Whether an audit across the active and pending dataset is worth an API that takes both and reveals only "the pending dataset changes the network key". That answer is a comparison of two secrets and needs its own review.
- Sub-GHz channel pages.
