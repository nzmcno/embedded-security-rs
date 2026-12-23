# Specification: embedded-sec-thread-dataset-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-42 |

## Problem

A Thread operational dataset holds everything a device needs to join a Thread
network: channel, PAN ID, names, the security policy, and two secrets, the
Network Key and the PSKc. `ot-ctl dataset active -x` and border router APIs
return it as one string of MeshCoP TLVs. Owners copy example datasets from
documentation, leave default identifiers in place, or change security policy
bits without knowing that some of them are inverted.

This package decodes a dataset that its owner supplies, reports such problems as
typed findings with stable codes, and never gives out either secret.

## Non-goals

- Commissioning, joining, attaching, MGMT_GET / MGMT_SET, any network function.
- Key or PSKc derivation, decryption.
- Generating or editing datasets. The encoder used by the tests is test-only.
- Any function that returns, prints, hashes or compares a secret. This includes
  a comparison of the keys of an active and a pending dataset. The PSKc derives
  from a passphrase a person chose, so an equality test invites guessing.
- Estimating the strength of a key.
- Evaluating channels on pages other than 0 (2.4 GHz).

## Evidence of gap

Checked 2026-12-23 (crates.io API queries `thread meshcop`, `openthread`,
`thread dataset`, `operational dataset`, `meshcop`, `thread tlv`, `thread
network 802.15.4`; crate sources downloaded and read, not built). Negative
search results are not proof of absence.

| Crate | Version | URL | License | no_std | What it does | Missing |
|---|---|---|---|---|---|---|
| `rs-thread-meshcop` | 0.1.4 | https://crates.io/crates/rs-thread-meshcop | Apache-2.0 (manifest) | yes (`src/lib.rs:1`) | `Dataset` with validation equal to OpenThread's, typed readers and writers, wiped on drop, `Debug` prints only the length (`src/dataset.rs:50-67`) | `rust-version = "1.95"` (repo floor 1.81); depends on the CoAP, DTLS, mesh, MLE and network crates of its family; public getters return both secrets (`src/tlv.rs:485,489`), and so do `as_bytes` and `PartialEq`; `validate` answers with one `Error::Parse` for every defect (`src/dataset.rs:157-173`); no findings |
| `openthread` | 0.5.0 | https://crates.io/crates/openthread | MIT OR Apache-2.0 (manifest) | yes (`src/lib.rs:3`) | Async bindings to the OpenThread C library, `OperationalDataset` struct | `rust-version = "1.88"`; needs the C library; both secrets are public fields of a type with derived `Debug` (`src/dataset.rs:16-43`); no findings |
| `openthread-sys` | 0.5.0 | https://crates.io/crates/openthread-sys | MIT OR Apache-2.0 (manifest) | yes (`src/lib.rs:34`) | Raw bindings | `rust-version = "1.86"`; C library, `unsafe` |
| `tpt-protocol-matter-thread` | 0.1.0 | https://crates.io/crates/tpt-protocol-matter-thread | MIT OR Apache-2.0 (crates.io) | yes, with `alloc` | Matter TLV and message headers | No Thread dataset |
| `openthread-async`, `openthread-rust` | 0.0.1, 0.1.4 | https://crates.io/crates/openthread-async , https://crates.io/crates/openthread-rust | MIT OR Apache-2.0, BSD-3-Clause (crates.io) | not checked | Judged by their descriptions only: OpenThread bindings | — |

Decision: **CREATE**. The gap is the audit layer and a result type without
secrets. Wrapping `rs-thread-meshcop` would raise the compiler floor to 1.95,
pull in a network stack, and reduce every malformed dataset to one error.

## Sources

The Thread specification is available from the Thread Group through a
registration form. **It was not read.** Everything here comes from OpenThread,
its documentation and Espressif's use of it. Statements about "the
specification" are OpenThread's own.

- **[OT]** openthread/openthread, tag `v2026.12.0`, commit
  `bc967cb5ef3f9a5cc880d2327b1c7a222768bb99`, BSD-3-Clause. Read, not copied.
  - TLV types: `include/openthread/dataset.h:272-319`; maximum length 254: `:256`.
  - Framing and validity: `src/core/meshcop/dataset.cpp:100-205`; required
    elements: `:223-249`; extended length form: `src/core/common/tlvs.hpp:85,854,870-890`.
  - Security policy bits: `src/core/thread/key_manager.hpp:118-131`, decoding
    `key_manager.cpp:83-110`, defaults `:66-81`, rotation time 672 h and 2 h
    `key_manager.hpp:81,86`, clamping `key_manager.cpp:557-565`; meaning
    `include/openthread/dataset.h:149-166`; flag length
    `src/core/meshcop/meshcop_tlvs.cpp:98-112`, `meshcop_tlvs.hpp:523-524`;
    test values `tests/unit/test_dataset.cpp:399-444`.
  - Effect of the bits: `src/core/meshcop/dataset_manager.cpp:563-567`
    (obtaining the key), `src/core/thread/mle_ftd.cpp:79-117` (routers).
  - Network name: `meshcop_tlvs.cpp:61-78`, `src/core/common/string.cpp:382-439`.
  - Channel: `src/core/thread/mle_tlvs.hpp:622-698`, pages and ranges
    `include/openthread/platform/radio.h:98-114`; channel mask:
    `meshcop_tlvs.cpp:192-253`, `meshcop_tlvs.hpp:714-731`.
  - Timestamps: `src/core/meshcop/timestamp.hpp:176-187`, `timestamp.cpp:58-86`.
  - Delay timer: `src/core/config/tmf.h:130-151` (30 s, 300 s),
    `meshcop_tlvs.hpp:595` (72 h), `dataset_manager.cpp:901-915`,
    `dataset_manager_ftd.cpp:138-154`.
  - Example datasets and values: `src/cli/README_DATASET.md`,
    `README.md`, `README_COMMISSIONING.md`.
- **[OT-2025]** the same repository, tag `thread-reference-20250612`, commit
  `8a19434b8ae56ed5ffbc931d3f1aa212823633c6`: wake-up channel, TLV type 74
  (`include/openthread/dataset.h:306`, `src/core/meshcop/meshcop_tlvs.hpp:238-240`).
  Removed by commit `0a2cad1e6592cd31e975cca7659d77e8c6edb1c5` (PR #13614),
  which calls it an experimental prototype that no longer matches the
  specification.
- **[OT-2023]** tag `thread-reference-20230706` and **[OT-2019]** tag
  `thread-reference-20191113`, commit `3dbd91aa2b70c7d5cc71b2c465ce3583a13dea79`:
  used to check that no policy bit changed polarity between versions, and for
  the former built-in network key (`key_manager.cpp:51-68`).
- **[OT-DOCS]** openthread/ot-docs, commit
  `f0deaf4fff33dd10df4db2b1e8f194a3268b1bf5`,
  `site/en/guides/border-router/external-commissioning/prepare.md:20-52`.
- **[OTBR]** openthread/ot-br-posix, commit
  `9e1af51c44fe69c9bb25e6d3438b199128b38fff`,
  `src/web/web-service/frontend/res/js/app.js:97-104` (form defaults),
  `src/rest/openapi.yaml:2337,2369,2474` (example values and dataset).
- **[ZEPHYR]** zephyrproject-rtos/zephyr, tag `v4.3.0`, commit
  `3568e1b6d5cdd51a6b964a2a1d6d29200fea2056`,
  `modules/openthread/Kconfig.thread:6-22` (default PAN ID and name; the network
  key has no default).
- **[IDF]** espressif/esp-idf, tag `v5.5.1`, commit
  `fcae32885b0296b32044cb99ecbdc50d98dddb83`,
  `components/openthread/Kconfig:59-98` and
  `examples/openthread/ot_cli/README.md:102,110`.

## Public API (sketch)

```rust,ignore
pub fn parse_dataset(bytes: &[u8]) -> Result<Dataset, Error>;
pub fn parse_dataset_hex(text: &str) -> Result<Dataset, Error>;

pub fn audit_dataset<const N: usize>(&Dataset, &Policy) -> Findings<N>;
pub fn audit_dataset_bytes<const N: usize>(&[u8], &Policy) -> Findings<N>;
pub fn audit_dataset_hex<const N: usize>(&str, &Policy) -> Findings<N>;

Policy::active(); Policy::pending(); Policy::with_max_rotation_hours(u16)
```

`Dataset` has a getter for every element. For the two secrets the getter returns
`SecretStatus { Missing, AllZero, DocumentedExample, Set }`. **`Dataset` does
not contain the secrets**: the parser classifies them while reading and keeps
only the status.

## Input/output formats

- Input: the TLV bytes, or the same as hexadecimal text (either case, ASCII
  whitespace around it is ignored, none inside).
- TLV: type u8, length u8, value. Length 0xFF announces the extended form with
  a u16 length after it. All integers are big-endian.

| Type | Element | Value |
|---|---|---|
| 0 | Channel | page u8, channel u16 |
| 1 | PAN ID | u16 |
| 2 | Extended PAN ID | 8 bytes |
| 3 | Network name | 0 to 16 bytes (empty is a finding) |
| 4 | PSKc | 16 bytes |
| 5 | Network key | 16 bytes |
| 7 | Mesh-local prefix | 8 bytes |
| 12 | Security policy | rotation time u16 in hours, then 1 or more flag bytes |
| 14 / 51 | Active / pending timestamp | u48 seconds, 15-bit ticks, authoritative bit |
| 52 | Delay timer | u32 milliseconds |
| 53 | Channel mask | entries of page u8, length u8, mask; channel *k* is bit 7 − *k* mod 8 of byte *k* / 8 |
| 74 | Wake-up channel (former, experimental) | as channel, if 3 bytes long |
| other | Unknown | type, offset and length are kept, the value is not |

Security policy flags. "Inverted" bits are **enabled when 0**.

| Bit | Mask | CLI letter | Meaning | Enabled when | OpenThread default |
|---|---|---|---|---|---|
| 0 | byte 0, 0x80 | `o` | obtaining the network key for out-of-band commissioning | 1 | enabled |
| 1 | 0x40 | `n` | native commissioning with the PSKc | 1 | enabled |
| 2 | 0x20 | `r` | Thread 1.0/1.1 routers | 1 | enabled |
| 3 | 0x10 | `c` | external commissioner authentication | 1 | enabled |
| 4 | 0x08 | `b` (former) | beacons, no longer interpreted | — | written as 0 |
| 5 | 0x04 | `C` | commercial commissioning | **0** | disabled |
| 6 | 0x02 | `e` | autonomous enrollment | **0** | disabled |
| 7 | 0x01 | `p` | network key provisioning | **0** | disabled |
| 8 | byte 1, 0x80 | — | ToBLE link | 1 | enabled |
| 9 | 0x40 | `R` | non-CCM routers | **0** | disabled |
| 10–12 | 0x38 | — | reserved, 1 by default | — | 1 |
| 13–15 | 0x07 | digit | version threshold for routing | — | 0 |

A missing second byte means the defaults for bits 8 to 15.

- Output: `Findings<N>` of `Finding { severity, kind }`.

## Duplicates, wrong lengths, extended lengths

- A **duplicate** type is an error (`DuplicateTlv`), for unknown types too, as in
  [OT]. Readers disagree on which copy counts, so any audit of one of them could
  be wrong.
- A **wrong length** is an error (`WrongLength`) and stops the decoding. [OT]
  accepts values that are too long and ignores the excess. This package does not,
  except for security policy flags, which have grown before. If a shortened key
  did not stop the decoding, the rest of the key would be read as TLV types and
  lengths, which are reported.
- The **extended length form** is decoded and reported as a finding, because [OT]
  rejects datasets that use it.

Other differences from [OT]:

- The network name is checked as strict UTF-8. [OT] checks only the pattern of
  leading and continuation bytes, so it accepts overlong forms, surrogates and
  values above U+10FFFF. `OPENTHREAD_CONFIG_ALLOW_EMPTY_NETWORK_NAME` allows the
  empty name.
- A channel mask with entries for other pages only is not reported as empty. A
  2.4 GHz build of [OT] refuses it (`meshcop_tlvs.cpp:151-156`).
- Channels are judged as by a 2.4 GHz build. A build for both bands accepts 1 to
  26 on pages 0 and 2 (`mle_tlvs.cpp:279-282`, `radio.hpp:189-192`).
- An empty dataset is an error here. In [OT] it is valid and deletes the stored
  one.

## Finding codes

Severity: High means that a secret is publicly known, that there is no network
key, or that the dataset cannot be read. Medium: OpenThread refuses, ignores or
changes the value, or the setting weakens the network (delay timers that
OpenThread changes are only Low). Low: unusual, check it.
Info: worth knowing, often a default.

| Code | Severity | Condition |
|---|---|---|
| `TDA-KEY-ZERO`, `TDA-PSKC-ZERO` | High | all 16 bytes are 0 |
| `TDA-KEY-EXAMPLE`, `TDA-PSKC-EXAMPLE` | High | equals a published example (list in `src/secret.rs`) |
| `TDA-MISSING-KEY` | High | no network key |
| `TDA-MISSING-PSKC` | Medium | no PSKc; a device keeps the one it had. An [OT] border agent that never had one uses 16 zero bytes (`border_agent.cpp:177-178`, `key_manager.cpp:210`) |
| `TDA-MISSING-ACTIVE-TS` | Medium | pending dataset without it; [OT] drops the dataset when the delay expires (`dataset_manager.cpp:933`). Low in an active dataset |
| `TDA-MISSING-PENDING-TS`, `TDA-MISSING-DELAY` | Medium | pending dataset without the element |
| `TDA-MISSING-…` | Low | another element of a complete dataset is absent |
| `TDA-PAN-BROADCAST` | Medium | PAN ID 0xFFFF |
| `TDA-PAN-DEFAULT` | Low | 0x1234, 0xABCD |
| `TDA-XPAN-INVALID` | Medium | all bytes 0x00 or all 0xFF |
| `TDA-XPAN-DEFAULT` | Low | dead00beef00cafe, 1111111122222222, dead1111dead2222 |
| `TDA-NAME-INVALID` | Medium | empty, not UTF-8, or with an ASCII control character |
| `TDA-NAME-DEFAULT` | Low | `OpenThread`, `OpenThread-ESP`, `OpenThreadDemo`, `OpenThreadGuide`, `ot_zephyr` |
| `TDA-PREFIX-INVALID` | Medium | not in fd00::/8 |
| `TDA-PREFIX-DEFAULT` | Low | fdde:ad00:beef:0::/64, fd00:db8:a0:0::/64 |
| `TDA-CHANNEL-RANGE` | Medium | page 0, channel outside 11–26 |
| `TDA-CHANNEL-PAGE` | Low | page other than 0; not evaluated |
| `TDA-CHANNEL-NOT-IN-MASK` | Low | page 0 channel missing from a mask that has others |
| `TDA-MASK-EMPTY` | Medium | page 0 only, and no channel from 11 to 26 |
| `TDA-WAKE-UP-CHANNEL` | Info | the former wake-up channel element is present |
| `TDA-ACTIVE-TS-INVALID`, `TDA-PENDING-TS-INVALID` | Medium | all bits set, which [OT] uses for "no timestamp" |
| `TDA-DELAY-SHORT` | Low | pending, below 30 000 ms; may be the time that is left |
| `TDA-DELAY-LONG` | Low | pending, above 72 h |
| `TDA-ACTIVE-HAS-PENDING` | Low | active dataset with a pending timestamp or delay timer |
| `TDA-SP-OBTAIN-KEY` | Low | bit `o` enabled |
| `TDA-SP-NATIVE`, `TDA-SP-EXTERNAL`, `TDA-SP-LEGACY-ROUTERS` | Info | bits `n`, `c`, `r` enabled |
| `TDA-SP-COMMERCIAL`, `TDA-SP-ENROLLMENT`, `TDA-SP-PROVISIONING` | Low | bits `C`, `e`, `p` enabled, often by writing 0 to an inverted bit |
| `TDA-SP-NON-CCM-ROUTERS` | Medium / Info | bit `R` enabled; Info while `C` is disabled, because it then has no effect |
| `TDA-SP-THRESHOLD-UNUSED` | Info | version threshold set while `r` is enabled, so it is not applied |
| `TDA-SP-RESERVED` | Low | a reserved bit is 0 |
| `TDA-SP-EXTRA-FLAGS` | Info | more than two flag bytes |
| `TDA-SP-ROTATION-SHORT` | Medium | below 2 h; [OT] raises it to 2 h |
| `TDA-SP-ROTATION-LONG` | Low | above the policy limit (672 h, the default) |
| `TDA-EXTENDED-LENGTH` | Medium | extended length form used |
| `TDA-UNKNOWN-TLV` | Info | a type that is not a dataset element; reported once, for the first |
| `TDA-E-…` | High | the dataset could not be decoded (`Error::code()`) |

A dataset that `dataset init new` creates in OpenThread yields
`TDA-SP-OBTAIN-KEY` (Low) and three Info findings, because of its default policy.

## Invariants

- No panic on any input. Every loop is bounded by the input length, at most 254
  bytes or 508 digits, checked first.
- No public value, message or error depends on the network key or PSKc beyond
  the four states of `SecretStatus`, as long as the TLV framing is intact.
- `len + dropped` is the number of findings. One dataset yields at most
  `MAX_FINDINGS` = 26.

## Resource limits

Estimates, not measurements, on a 32-bit target: `Dataset` about 270 bytes,
`Findings<26>` about 430 bytes. No heap, no recursion, no copy of the input.

## Error model

`Error` (`#[non_exhaustive]`, `Copy`, `Eq`, `Hash`, `Display`,
`core::error::Error`, stable `code()`): `Empty`, `TooLong`, `Truncated`,
`WrongLength`, `DuplicateTlv`, `MalformedChannelMask`, `InvalidHexDigit`,
`OddHexLength`. They carry offsets and the name of the element. The wrong length
itself and the duplicated type are not included.

## Dependencies / features

None at runtime. `alloc`/`std` exist per repository skeleton and do not change
the API. Dev: `proptest = "1"`. Fuzz: `libfuzzer-sys = "0.4"`.

## Licensing rationale

Written from the observed format. No OpenThread, ESP-IDF or crate code was
copied or translated. Published example values are facts and are quoted with file
and line. MIT OR Apache-2.0.

## Threat model

- Hostile dataset: bounded, panic-free, the name is escaped when printed.
- Leakage through logs: `Dataset`, errors and findings hold no secret. Residual
  points:
  - The caller's input still holds both secrets.
  - `…-ZERO` and `…-EXAMPLE` say that a secret is one of a few public values. The
    report does not say which. Such a network is compromised anyway.
  - **Damaged framing.** If a length or type byte is wrong or a byte is missing,
    by accident or by intent, bytes of a secret can end up in the position of a
    type, a length or any other element, even as the whole network name, and be
    returned and printed as such. Offsets can depend on them too. Someone who can
    alter a dataset they cannot read, and who sees every report, can use that to
    learn secret bytes. Do not offer the audit as a service on datasets that
    others may modify.
  - PAN ID, extended PAN ID, name and prefix identify a network and are printed.
- Mis-audit: a wrong bit polarity would report a weak policy as strong. The
  polarity was checked in three OpenThread versions and is tested bit by bit.

## Synthetic examples

- Test fixtures use two invented ASCII secrets, so that a leak as text is found.
- Known answers: the datasets printed in [OT] `README_DATASET.md:761,768,793`
  and [IDF] `ot_cli/README.md:102`, decoded by hand. Their secrets are public.

## Acceptance cases

Every finding present and absent, every one of the 16 flag bits alone, both
dataset kinds, truncation at every byte, extended lengths, duplicates, each
wrong length, hexadecimal input errors, all `Debug` and `Display` output of
intact, damaged and truncated datasets searched for the secrets as hexadecimal,
byte list and text, equal output for different secrets, no panic and round trip
as properties, fuzz target `dataset_parser`.

## Validation status

NOT_RUN.
