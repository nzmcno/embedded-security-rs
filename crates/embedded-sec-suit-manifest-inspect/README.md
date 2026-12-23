# embedded-sec-suit-manifest-inspect

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Describes an IETF SUIT envelope (firmware update manifest, CBOR) without a heap
and lists what a device could refuse or what weakens it. For owners of an
update system who want to check a manifest before publishing it, or to learn
why a device refuses one.

## Read this first

- **No signature or MAC is verified.** "Has a signature" does not mean "the
  signature is valid". `Envelope::authentication()` only shows what is there.
- **An empty list of findings is not an approval.** Nothing is executed, and
  the limitations below name defects that give no finding.
- **The format is not an RFC yet.** This crate follows
  draft-ietf-suit-manifest-38 (4 November 2026, in the RFC Editor queue on
  2026-12-23) and its extension drafts. Key numbers changed between drafts: up
  to revision 28 `suit-install` was 17, now it is 20. A manifest for an old
  draft gives `SUIT-UNKNOWN-MANIFEST-KEY`, and its commands are not seen.
- This is not a manifest processor. A device that installs updates needs one.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (library; dev-dependency `proptest` 1.12 needs newer) |

## Features

| Feature | Default | Effect |
|---|---|---|
| `sha2` | no | Compares SHA-256, SHA-384 and SHA-512 digests of the manifest and of severed members, with RustCrypto `sha2` 0.10 |
| `alloc` | no | Reserved; no allocating API today |
| `std` | no | Implies `alloc`; reserved |

Without `sha2`, every digest gives `SUIT-DIGEST-NOT-CHECKED` (Info). **Enable
it for a check before publication**; a wrong digest is otherwise not found.

## Example

```rust,ignore
use embedded_sec_suit_manifest_inspect::{assess, parse, AssessPolicy, Command, CommandSet, Section};

let envelope = parse(&input)?; // the error names reason, part and offset

for step in envelope.commands(Section::Install).into_iter().flatten() {
    log(step.offset(), step.command());
}

let policy = AssessPolicy::new()
    .with_minimum_sequence_number(installed_sequence_number)
    .with_forbidden(CommandSet::EMPTY.with(Command::Swap));
for finding in assess(&envelope, &policy).iter() {
    log(finding.code(), finding.severity());
}
```

`examples/inspect_suit.rs` does this for a file on a host.

## Errors and findings

An **error** means that nothing was judged: malformed CBOR, a wrong type where
the format leaves no choice, another manifest version, or a limit of this crate
(`Error::is_limit`). Only the first error is reported. Everything that can
still be described is a **finding** with a stable code. Findings about places in
the input carry a count and the offset of the one that was read first.

| Severity | Codes (`SUIT-` left out) |
|---|---|
| High | `MANIFEST-MISSING`, `AUTH-MISSING`, `AUTH-NO-BLOCK`, `AUTH-NO-KNOWN-BLOCK`, `AUTH-LENGTH`, `ALGORITHM-MISSING`, `ALGORITHM-WEAK`, `DIGEST-LENGTH`, `DIGEST-MISMATCH`, `DUPLICATE-KEY`, `VERSION-MISSING`, `SEQUENCE-NUMBER-MISSING`, `SEQUENCE-NUMBER-LOW`, `COMMON-MISSING`, `FETCH-UNCHECKED`, `FORBIDDEN-COMMAND` |
| Medium | `TRAILING-BYTES`, `KEY-ORDER`, `AUTH-AFTER-MANIFEST`, `AUTH-MAC-ONLY`, `AUTH-BLOCK-UNKNOWN`, `AUTH-PAYLOAD-ATTACHED`, `ALGORITHM-UNPROTECTED`, `ALGORITHM-NOT-INTEGER`, `ALGORITHM-UNKNOWN`, `ALGORITHM-MISMATCH`, `DIGEST-ALGORITHM-UNKNOWN`, `IMAGE-DIGEST-ALGORITHM-UNKNOWN`, `IMAGE-DIGEST-MISSING`, `MEMBER-UNAUTHENTICATED`, `MEMBER-ABSENT`, `NO-COMPONENTS`, `UNKNOWN-ENVELOPE-KEY`, `UNKNOWN-MANIFEST-KEY`, `UNKNOWN-COMMAND`, `UNKNOWN-PARAMETER`, `VENDOR-CHECK-MISSING`, `CLASS-CHECK-MISSING`, `FETCH-CHECK-UNKNOWN`, `INVOKE-UNVERIFIED`, `COMPONENT-INDEX-RANGE`, `COMPONENT-INDEX-MISSING`, `SHARED-COMMAND`, `BAD-ARGUMENT`, `BAD-PARAMETER`, `PARAMETER-NOT-SET`, `SOFT-FAILURE-OUTSIDE` |
| Low | `UNTAGGED`, `NON-SHORTEST`, `INDEFINITE-LENGTH`, `AUTH-CRITICAL-HEADER`, `ALGORITHM-DEPRECATED`, `ALGORITHM-NOT-RECOMMENDED`, `SEQUENCE-NUMBER-ZERO`, `NO-VALIDATE`, `VENDOR-CHECK-PARTIAL`, `CLASS-CHECK-PARTIAL`, `IMAGE-SIZE-MISSING`, `CUSTOM-COMMAND`, `CUSTOM-PARAMETER`, `SOFT-FAILURE` |
| Info | `AUTH-NO-KEY-ID`, `DIGEST-NOT-CHECKED`, `DEPENDENCIES`, `COMPONENT-FACTS-UNKNOWN` |

`MEMBER-ABSENT` is Info for text and CoSWID. `DIGEST-NOT-CHECKED` is Medium if the
digest has extension elements. Severities are this crate's own judgement.
Conditions and sources: `../../specifications/suit-manifest-inspect.md`.

`ALGORITHM-DEPRECATED` appears for ES256, ES384, ES512 and EdDSA. RFC 9864
deprecates these identifiers because they do not name the curve; the algorithms
are not broken. Many verifiers know only the old identifiers, so check yours
before you change.

`AUTH-LENGTH` compares only the length of a signature or MAC with its algorithm.
A signature of the right length can still be wrong.

## "Unknown" is an answer

The commands are read in order, not executed. `Evidence` and `FetchCheck` say
`Unknown` when the answer may be in a severed member that is not in the input,
behind an unknown command, in a dependency, or on only one branch.
`Evidence::Seen` means "on at least one path".

`SUIT-FETCH-UNCHECKED` means that something is fetched into a component and no
image-match, check-content or dependency-integrity follows in any sequence, or
only after the component was invoked. A check that a try-each, soft failure or
disabled strict order can bypass gives `SUIT-FETCH-CHECK-UNKNOWN`. So does a copy of
unchecked data: the crate does not track the source of a copy, and the check of
the copy may be enough.

`SUIT-INVOKE-UNVERIFIED` is about every start of the device, not about the update:
validate, load and invoke have no integrity check before the invoke. It does not
look at which component was checked, or whether the check can be bypassed. The
three examples of trust-domains-12 give it, because they have no validate.

## Resource use (estimates, not measurements)

- `Envelope`: about 2.5 KB on 64-bit and 1.7 KB on 32-bit targets, rounded. It
  borrows the input and is `Copy`; pass references.
- `Findings`: about 2 KB, returned by value.
- Plan about 10 KB of stack for `parse` and `assess` on a 32-bit target until it
  has been measured.
- No heap, no recursion. Nested items are scanned again at each level, so the
  work is at most the input length times a constant given by the limits.

| Limit | Value |
|---|---|
| CBOR nesting inside one byte string (`MAX_CBOR_DEPTH`) | 8 |
| Nested command sequences, a try-each list included (`MAX_SEQUENCE_DEPTH`) | 8 |
| Entries of a decoded map (`MAX_MAP_ENTRIES`) | 32 |
| Components (`MAX_COMPONENTS`) | 32 |
| Signatures and MACs (`MAX_AUTHENTICATORS`) | 8 |

## Differences from a real processor

- The first of duplicate keys counts here. A processor may use the last one or
  refuse the manifest. That is why `SUIT-DUPLICATE-KEY` is High.
- Longer CBOR heads and indefinite arrays and maps are accepted and reported.
  Strings in chunks are an error.
- Bytes after an item are reported and otherwise ignored.
- A processor may support only a few commands and algorithms. Use
  `with_forbidden` for commands your devices lack.
- `strict-order` set to false is never taken back in the fetch check, although a
  later command may set it to true again.

## Limitations

- One envelope at a time. Dependency manifests are counted, not read; pass an
  integrated dependency to `parse` separately.
- Not decoded: text (only that it is a map), CoSWID, versions, wait
  information, component metadata, encryption information, invoke arguments,
  recipients of COSE_Mac.
- `Step::parameters()` does not list the maps of override-multiple. The
  findings do cover them.
- Envelope members without a digest in the manifest are reported, not read.
- A repeated key in a map that is not decoded, for example inside the text map,
  gives `SUIT-KEY-ORDER` instead of `SUIT-DUPLICATE-KEY`.
- Not reported: an integrated payload that no URI names, or a fragment URI
  without a payload; a vendor or class identifier that is not a proper UUID
  (only the length is checked); an empty command sequence; an image digest that
  or another parameter that is set only in an update sequence although validate,
  load or invoke needs it after a reboot; process-dependency without
  dependency-integrity before it; a parameter that is set twice with different
  values (set-parameters does not change one that is already set, override does);
  an image digest with extension elements; a component that is listed twice.
- The table of COSE algorithms is a copy of the IANA registry of 2026-12-23.
- SHAKE128 and SHAKE256 digests are recognised, not computed.

## Output and secrets

`Debug` and `Display` print no URIs, content, identifiers, payload names, key
identifiers or signatures. They do print numbers (commands, parameters,
algorithms, integer values), offsets and lengths. In a damaged or hostile input a
number can be anything. `reference_uri()`, `signed_bytes()`, `SuitDigest::bytes()`,
`ParameterValue::Text` and `IntegratedMember::name` return the content itself; URIs
can hold credentials.

## Reused crates vs. new code

- `sha2` (RustCrypto) computes digests, only with the feature `sha2`.
- The CBOR reader is new. The findings need offsets, longer heads, key order and
  duplicates, which the crates we looked at drop, or they need a newer Rust.
- `dress-up` is a `no_std` SUIT parser and interpreter for devices, and
  `suit_validator` verifies and processes manifests. `taylor` writes envelopes and
  `brody` signs them. None of them lists commands and defects, which is what this
  crate adds. To install updates, use a processor, not this crate.

The comparison with versions and licences is in the specification.

## License

Licensed under either of MIT or Apache-2.0 at your option.
