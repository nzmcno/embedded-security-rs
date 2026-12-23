# Specification: embedded-sec-suit-manifest-inspect

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE (description and findings for SUIT envelopes; no signature verification, no execution) |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED (self-review) |
| Validation | NOT_RUN |
| Owner | agent-52 |
| Date | 2026-12-23 |

## Problem

The owner of an update system wants to check a SUIT manifest before it is
published, or to learn why a device refuses one. The input is a byte slice with
one SUIT envelope (CBOR). The output is a typed description and a list of
findings with stable codes. What cannot be judged without executing the manifest
or without missing parts is reported as unknown, never as fine.

## Non-goals

- **No signature or MAC verification.** "Has a signature" does not mean "the
  signature is valid".
- No execution and no simulation of a manifest processor; parameter values are
  listed, not evaluated.
- No creation, signing or repair of manifests.
- No decryption, no payload inspection, no fetch.
- No processing of dependency manifests. An integrated dependency can be passed
  to the crate as its own input.
- No decoding of the text map, CoSWID, version conditions, wait information,
  component metadata or encryption information beyond well-formedness of the
  outer item.

## State of the documents (checked 2026-12-23)

| Document | State | Used for |
|---|---|---|
| RFC 9019 | Informational, May 2021 | architecture |
| RFC 9124 | Informational, January 2022 | information model, threats |
| draft-ietf-suit-manifest-**38** (2026-11-04) | RFC Editor queue, **not an RFC** | format, keys, commands |
| draft-ietf-suit-trust-domains-12 | RFC Editor queue | dependencies, keys 5, 15, 18, 24 |
| draft-ietf-suit-update-management-17 | RFC Editor queue | keys 6, 14; commands 4, 25 to 29, 34, 35 |
| draft-ietf-suit-firmware-encryption-26 | RFC Editor queue | parameter 19 (proposed, "TBD19") |
| draft-ietf-suit-mti-23 | RFC Editor queue | algorithm profiles (background) |
| RFC 9052, IANA COSE registry | RFC / registry copy of 2026-12-23 | authentication blocks, algorithms |

Section numbers below without a document name refer to draft-ietf-suit-manifest-38.
Key numbers changed between drafts. `suit-install` was 17 up to revision 28 and
is 20 since revision 29; revision 16 numbered most sequences differently. A
manifest for an old draft therefore shows up with unknown keys. The numbers of
the drafts are IANA requests; the IANA SUIT registry page was not readable for
this check.

## Evidence of gap

Checked 2026-12-23 through the crates.io API, GitHub search and the published
source archives. Negative search results are not proof of absence.

| Crate | Version | What it does | Draft | no_std | Why it does not cover this | License |
|---|---|---|---|---|---|---|
| [`taylor`](https://crates.io/crates/taylor) | 0.2.2 (2026-10-19) | Ariel OS tool that **writes** envelopes from JSON | not stated | no | Its `parse` reads JSON, not CBOR; no inspection, no findings, no severable members | MIT OR Apache-2.0 |
| [`brody`](https://crates.io/crates/brody) | 0.1.1 (2026-10-09) | **Signs** envelopes with COSE_Sign1 (ES256, ES384) | 37 (changelog) | no | Decodes only the envelope and the wrapper, in order to append a block; does not look into the manifest | MIT OR Apache-2.0 |
| [`dress-up`](https://crates.io/crates/dress-up) | 0.1.1 (2026-06-19) | **Closest match**, see below. Parser and interpreter for devices | 34 | yes | Executes instead of describing; stops at the first error; no findings | MIT OR Apache-2.0 |
| [`suit_validator`](https://crates.io/crates/suit_validator) | 0.1.3 (2026-02-25) | Verifies and processes manifests | 34 | yes | Needs keys, accepts exactly one authentication block, rejects instead of describing; edition 2024; archive has no licence file | MIT (declared) |
| [`cose_minicbor`](https://crates.io/crates/cose_minicbor) | 0.1.1 | COSE verification for `suit_validator` | - | yes | No SUIT structure | see crate |
| [`manny`](https://crates.io/crates/manny) | 0.1.0 | Published source prints "Hello, world!" | - | no | Nothing to reuse | see crate |
| [`pamoja-update`](https://crates.io/crates/pamoja-update) | 0.2.1 | Own CBOR manifest modelled on RFC 9124 | - | - | Not the SUIT serialization | MIT |

### `dress-up`: what it does and does not do

Read on 2026-12-23: README, `Cargo.toml`, `lib.rs`, `auth.rs`, `manifest.rs`, the
error type and the example `dump_manifest`, from a GitHub snapshot of `main` that
carries the version number 0.1.1. Its commit is not known, and the snapshot was not
compared with the crates.io archive.

It does: compare the manifest digest; hand each authentication block to a callback of
the caller until one is accepted; walk the shared sequence and one command sequence
for each component and call the operating system through hooks (vendor, class and
device identifier, image match, slot, content, abort, try-each, write, fetch); report
version, sequence number and which sequences exist. It is `no_std` and zero-copy.

It does not: support severable members or reporting policies (README); list commands
or parameters to the caller (those types are private to the crate); report COSE
headers or algorithms; report duplicate keys, longer encodings, trailing bytes or
several defects at once. Commands other than those above, for example copy, swap,
invoke and run-sequence, are marked "in progress" in its README. `dump_manifest`
prints the wrapper, the raw manifest value, the version and the sequence number.

It therefore does not cover this capability, and this crate does not replace it: a
device that wants to install an update needs a processor such as `dress-up`.

Outside Rust: `suit-processor` (Nordic) and `libcsuit` are C processors. The
GitHub project `busserull/suit-manifest-generator` is a generator without a
licence statement. The Ariel OS source tree was not searched (API rate limit).

**Decision: CREATE.** `dress-up` and `suit_validator` answer "may this device
install this manifest". The question here is "what is in it and what is wrong
with it", also for manifests those crates reject. A device should keep using a
real manifest processor. `dress-up` cannot serve as the parser underneath: its
command and parameter types are private, and its dependency `minicbor` 2 needs Rust
1.85, above the MSRV floor of 1.81. Look again when either changes.

### CBOR: own bounded reader

| Crate | Version | License | Reason against |
|---|---|---|---|
| `minicbor` | 2.3.1 | BlueOak-1.0.0 | edition 2024, needs Rust 1.85; `skip` without `alloc` fails on some indefinite items; does not report duplicate keys or longer encodings |
| `cbor2` | 1.3.1 | MIT | MSRV 1.89, serde based |
| `ciborium-ll` | 0.2.2 | Apache-2.0 | Its header type drops the original length of a head, so longer encodings cannot be reported |

The findings need offsets, longer-than-necessary heads, indefinite lengths, key
order and duplicates. A reader that keeps them is small: heads, a bounded
non-recursive scan, and views on items.

## Public API

```rust,ignore
pub fn parse(input: &[u8]) -> Result<Envelope<'_>, Error>;
pub fn assess(envelope: &Envelope<'_>, policy: &AssessPolicy) -> Findings;

impl<'a> Envelope<'a> {
    pub fn is_tagged(&self) -> bool;
    pub fn authentication(&self) -> Option<&Authentication<'a>>;
    pub fn manifest(&self) -> Option<&Manifest<'a>>;
    pub fn section(&self, section: Section) -> SectionState<'a>;
    pub fn has_unauthenticated_member(&self, section: Section) -> bool;
    pub fn commands(&self, section: Section) -> Option<Commands<'a>>;
    pub fn integrated(&self) -> IntegratedMembers<'a>;
    pub fn component(&self, index: u8) -> Option<ComponentSummary>;
    pub fn check_manifest_digest(&self) -> DigestCheck;
    pub fn check_section_digest(&self, section: Section) -> DigestCheck;
}
```

- `SectionState` is `Absent`, `Inline` or `Severed { digest, present }`.
  `has_unauthenticated_member` tells about members without a digest in the manifest.
- `ComponentSummary` answers with `Evidence::{Seen, NotSeen, Unknown}` and
  `FetchCheck::{NothingOpen, Missing, Unknown}`.
- `DigestCheck` is `Matches`, `Mismatch` or `NotChecked(reason)`.
- No function says with a `bool` that something is checked, signed or safe.

## What is an error and what is a finding

An **error** ends the inspection. It names the part, the offset and the reason:
CBOR that is not well-formed, a wrong type where the format leaves no choice,
an unsupported manifest version, a wrong tag, an odd number of elements in a
sequence, or a limit of this crate. Each of these also makes a processor stop,
except the limits, which are this crate's own.

Everything that can still be described is a **finding**: missing fields, longer
encodings, duplicate keys, wrong parameter types, unknown commands.

## Rules for reading

- Digests cover the byte string **with its header, as encoded** (§8.3, §8.4.12).
- The first of duplicate keys is used, as `dress-up` and `brody` do. Another
  processor may use the last one, so the finding is High.
- Execution order for the flow analysis: shared sequence, dependency-resolution,
  payload-fetch, candidate-verification, install, validate, load, invoke.
  The shared sequence is repeated before each of the others (§5.3.2, §5.3.3).
  Uninstall is walked after them and does not change what is known about the update,
  but a fetch in it needs a check in it.
- A parameter counts as `Seen` when at least one path sets it. A severed and
  absent sequence, an unknown or custom command, a processed dependency or an
  unknown component index turns `NotSeen` into `Unknown`.
- Fetch check: a fetch marks its components as unchecked. An unconditional
  image-match, check-content or dependency-integrity on the component clears the
  mark. A check inside try-each, under soft failure or with strict order off
  does not clear it, because a failure need not stop the procedure; the answer
  is then unknown. Copy and swap pass the mark on and also give unknown. After an
  invoke of the component a check comes too late. A check in a repeated shared
  sequence gives unknown.
- A signature or MAC must have a length its algorithm can produce (RFC 9053 §2.1,
  §3.1, §3.2; RFC 8032 for Ed25519 and Ed448; RFC 9964 for ML-DSA; at least 2048
  bits for RSA, RFC 8230 §6.1 and RFC 8812 §2). Not judged: HSS-LMS, WalnutDSA,
  unknown algorithms. Length 0 is always wrong.

## Findings

There are 65 codes. Severities are this crate's own judgement, not taken from a
standard.

| Code | Severity | Condition | Basis |
|---|---|---|---|
| `SUIT-UNTAGGED` | Low | no tag 107 | App. A |
| `SUIT-TRAILING-BYTES` | Medium | bytes after the item in the input or in a wrapped byte string | App. A |
| `SUIT-DUPLICATE-KEY` | High | same key twice in a map this crate decodes | RFC 8949 §5.6 |
| `SUIT-KEY-ORDER` | Medium | keys of any map not strictly ascending | §8.1 |
| `SUIT-NON-SHORTEST` | Low | head longer than necessary | RFC 8949 §4.2.1 |
| `SUIT-INDEFINITE-LENGTH` | Low | indefinite array or map | RFC 8949 §4.2.1 |
| `SUIT-AUTH-AFTER-MANIFEST` | Medium | wrapper placed after the manifest | §8.3 |
| `SUIT-UNKNOWN-ENVELOPE-KEY` | Medium | key not known here | §11.1 |
| `SUIT-MANIFEST-MISSING` | High | no key 3 | App. A |
| `SUIT-AUTH-MISSING` | High | no key 2 | §8.3 |
| `SUIT-AUTH-NO-BLOCK` | High | digest only, no block | §8.3 |
| `SUIT-AUTH-NO-KNOWN-BLOCK` | High | blocks, but none with one of the four COSE tags | §8.3 |
| `SUIT-AUTH-LENGTH` | High | signature or MAC empty, or its length does not fit the algorithm | RFC 9053, 9864, 9964 |
| `SUIT-AUTH-MAC-ONLY` | Medium | every known block is a MAC | crate policy |
| `SUIT-AUTH-BLOCK-UNKNOWN` | Medium | block without one of the four COSE tags | §8.3 |
| `SUIT-AUTH-PAYLOAD-ATTACHED` | Medium | COSE payload not nil | §8.3 |
| `SUIT-AUTH-CRITICAL-HEADER` | Low | `crit` header present | RFC 9052 §3.1 |
| `SUIT-AUTH-NO-KEY-ID` | Info | no `kid` | RFC 9052 §3.1 |
| `SUIT-ALGORITHM-MISSING` | High | no `alg` header | RFC 9052 §3.1 |
| `SUIT-ALGORITHM-UNPROTECTED` | Medium | `alg` in the unprotected header | RFC 9052 §3.1 |
| `SUIT-ALGORITHM-UNKNOWN` | Medium | algorithm not in this crate's table | IANA COSE |
| `SUIT-ALGORITHM-NOT-INTEGER` | Medium | `alg` is text or has another type; not judged | RFC 9052 §3.1 |
| `SUIT-ALGORITHM-MISMATCH` | Medium | MAC algorithm in a signature or the reverse | RFC 9052 §4, §6 |
| `SUIT-ALGORITHM-WEAK` | High | RS1 (SHA-1) | IANA COSE |
| `SUIT-ALGORITHM-DEPRECATED` | Low | ES256, ES384, ES512, EdDSA identifiers | RFC 9864 |
| `SUIT-ALGORITHM-NOT-RECOMMENDED` | Low | registry says "No" | IANA COSE |
| `SUIT-DIGEST-ALGORITHM-UNKNOWN` | Medium | digest of manifest or section, algorithm not in §10 list | §10 |
| `SUIT-DIGEST-LENGTH` | High | digest length does not fit the algorithm | §10 |
| `SUIT-DIGEST-MISMATCH` | High | computed digest differs (feature `sha2`) | §8.3, §8.4.12 |
| `SUIT-DIGEST-NOT-CHECKED` | Info; Medium for a digest with extension elements | digest not compared, with reason | crate policy |
| `SUIT-IMAGE-DIGEST-ALGORITHM-UNKNOWN` | Medium | same, for image digests | §10 |
| `SUIT-MEMBER-UNAUTHENTICATED` | Medium | envelope member without a digest in the manifest | §8.6 |
| `SUIT-MEMBER-ABSENT` | Medium; Info for text and CoSWID | digest in the manifest, member not in the envelope | §8.6 |
| `SUIT-VERSION-MISSING` | High | no key 1 | §8.4.1 |
| `SUIT-SEQUENCE-NUMBER-MISSING` | High | no key 2 | §8.4.2 |
| `SUIT-SEQUENCE-NUMBER-ZERO` | Low | value 0; legal, but leaves no lower number to refuse | §8.4.2 |
| `SUIT-SEQUENCE-NUMBER-LOW` | High | below the number in the policy | §8.4.2 |
| `SUIT-COMMON-MISSING` | High | no key 3 | §8.4.5 |
| `SUIT-NO-COMPONENTS` | Medium | no component list, or an empty one | §8.4.5 |
| `SUIT-UNKNOWN-MANIFEST-KEY` | Medium | unknown key in manifest, common part or dependency entry | §11.2 |
| `SUIT-NO-VALIDATE` | Low | no validate sequence, or no integrity check in it | §8.4.6 |
| `SUIT-DEPENDENCIES` | Info | dependencies declared; they are not inspected | trust-domains |
| `SUIT-VENDOR-CHECK-MISSING`, `SUIT-CLASS-CHECK-MISSING` | Medium | condition in no visible sequence | §6.2 |
| `SUIT-VENDOR-CHECK-PARTIAL`, `SUIT-CLASS-CHECK-PARTIAL` | Low | condition only on some paths or outside the shared sequence | §6.2 |
| `SUIT-IMAGE-DIGEST-MISSING` | Medium | no digest set for a component | §6.2 |
| `SUIT-IMAGE-SIZE-MISSING` | Low | no size set for a component | RFC 9124 |
| `SUIT-COMPONENT-FACTS-UNKNOWN` | Info | digest or size cannot be told | crate policy |
| `SUIT-FETCH-UNCHECKED` | High | fetched, no later check, or only after the invoke | RFC 9124 |
| `SUIT-FETCH-CHECK-UNKNOWN` | Medium | cannot be told without executing | crate policy |
| `SUIT-INVOKE-UNVERIFIED` | Medium | invoke, and no integrity check before it in validate, load or invoke | crate policy |
| `SUIT-COMPONENT-INDEX-RANGE` | Medium | index beyond the component list, also as the source of a copy | §6.5 |
| `SUIT-COMPONENT-INDEX-MISSING` | Medium | more than one component, sequence does not begin with set-component-index | §6.2 |
| `SUIT-UNKNOWN-COMMAND` | Medium | code not known here | §6.1 |
| `SUIT-CUSTOM-COMMAND` | Low | code below -256 | §8.4.11 |
| `SUIT-SHARED-COMMAND` | Medium | command or custom parameter not allowed in the shared sequence | §6.2, App. A |
| `SUIT-FORBIDDEN-COMMAND` | High | command in the caller's forbidden set | caller policy |
| `SUIT-BAD-ARGUMENT` | Medium | argument has the wrong form | App. A |
| `SUIT-BAD-PARAMETER` | Medium | parameter value has the wrong form | App. A |
| `SUIT-UNKNOWN-PARAMETER` | Medium | parameter not known here | §6.1 |
| `SUIT-CUSTOM-PARAMETER` | Low | parameter below -256 | §8.4.8.16 |
| `SUIT-PARAMETER-NOT-SET` | Medium | command needs a parameter that no earlier command sets | §8.4.9 |
| `SUIT-SOFT-FAILURE` | Low | soft failure set to true in run-sequence | §8.4.8.15 |
| `SUIT-SOFT-FAILURE-OUTSIDE` | Medium | soft failure set outside try-each and run-sequence | §8.4.8.15 |

Points where the drafts are not consistent: §8.4.9 reserves labels from -256
upward for IANA and §8.4.11 says "less than -256" for custom commands, while the
IANA section starts private use at -256. This crate treats only codes below -256
as custom; -256 is reported as unknown. Parameter 25 (fetch arguments) is in the
CDDL but not in the IANA table; it is known here. The template in trust-domains-12
§8.1 puts set-parameters into the shared sequence, which the CDDL does not allow;
it gives `SUIT-SHARED-COMMAND`.

## Limits

| Limit | Value | Over the limit |
|---|---|---|
| CBOR nesting in one byte string | 8 | error |
| nested sequence levels (a try-each list counts as one) | 8 | error |
| entries in one decoded map | 32 | error |
| components | 32 | error |
| signatures and MACs together | 8 | error |

An error at a limit says that nothing was judged; a partial description would
need a second kind of "unknown" everywhere.

## Invariants

- No panics, no `unsafe`, no heap, no recursion on input.
- Every loop consumes input or ends at a constant.
- `Findings` has room for the largest possible number of findings (90 of 91 places).
- `Debug` output does not contain URIs, content, invoke arguments, component
  identifiers, integrated payload names, key identifiers or signatures.

## Threat model

Hostile input: truncation, huge lengths, deep nesting, long maps, duplicate
keys, longer encodings that hide a key. A manifest crafted to look clean: see
the README for ways that remain (for example a custom command that skips a
check; it is itself reported). Not covered: forged signatures.

## Tests (authored, not run)

Synthetic manifests built byte by byte: a complete hand-written envelope with
byte comments; builders for variants. Each finding present and absent; every
truncation; limits at the boundary and one above; severed members present,
absent, changed and without a digest; digest checks against digests computed in
the test with `sha2`; redaction with a marker in every string field; property
tests for "never panics"; one fuzz target. The draft's own examples are not
copied: the IETF Trust's list of code components (version 3.0) names CBOR and tables
of values, so they would come under the Revised BSD licence. They were only used to
check by hand that the digests cover the byte string header (`shasum -a 256`;
Example 0, and the severed install and text of Example 2).
