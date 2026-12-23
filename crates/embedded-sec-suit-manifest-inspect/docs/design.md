# Design

## Problem

Describe one supplied SUIT envelope without a heap and report what a device
could refuse or what weakens the manifest, so that "cannot be told" is never
confused with "fine".

## Non-goals

Signature verification, execution or simulation, creation, repair, decryption,
fetching, dependency manifests.

## Evidence of gap

See `../../../specifications/suit-manifest-inspect.md` (checked 2026-12-23).

## Module layout

- `cbor.rs`: bounded reader. `open` checks one byte range once and collects
  `EncodingNotes`; `Value`, `Items` and `read_map` are views on it.
- `names.rs`: numbers of commands, parameters, algorithms and sections.
- `digest.rs`: SUIT_Digest and the optional comparison.
- `auth.rs`: authentication wrapper and COSE headers.
- `sequence.rs`: walk over a command sequence with nested sequences.
- `flow.rs`: what the sequences set, fetch and check.
- `envelope.rs`: envelope, manifest, common part; `parse`.
- `finding.rs`, `assess.rs`: findings and the policy.
- `sets.rs`, `error.rs`: small types.

## Decisions

1. **Errors stop, findings do not.** An error says that nothing was judged. A
   partial description would need a second kind of "unknown" everywhere.
2. **Own CBOR reader.** The findings need offsets, head lengths, key order and
   duplicates. Keys are compared by value, so `03` and `18 03` are the same key.
3. **The scan is not recursive.** A stack of 8 frames holds the open containers.
   Byte strings are opened one by one with a new scan.
4. **The iterators read the same bytes with the same code as `parse`.** An error
   there cannot happen; it would end the iteration instead of panicking.
5. **Findings are aggregated.** Repeated defects are one finding with a count and
   an offset, so hostile input cannot fill the list. The largest possible number
   is 90; there is room for 91.
6. **The version is looked up first.** Another version may use other types, and
   "version 2" is a better answer than "expected a byte string".
7. **Unauthenticated members are not read.** Nothing protects them, so what they
   contain must not change the description of the manifest.

## Rules of the flow analysis

Order: shared sequence, dependency-resolution, payload-fetch,
candidate-verification, install, validate, load, invoke, uninstall. The draft runs
the shared sequence before each of the others (§5.3.2, §5.3.3). It is therefore
walked again before each of them, but its findings are recorded once. A fetch in it
needs a new check after every repetition. A check in a repetition only sets "maybe
checked", because a processor may handle the shared sequence in another way.

**Target.** With one component the target is that component. With several it is
unknown until set-component-index or override-multiple. Without components it is
always unknown. A nested sequence starts with the target of its parent. If it
changes the target, the target of the parent is unknown afterwards, because the
draft does not say which index holds then.

**Parameters.** A parameter counts as set for the target if any path sets it. If
the target is unknown, the parameter counts as "maybe set" for all components.

**Hidden commands.** A severed sequence that is not in the input, an unknown or
custom command, a processed dependency, or a parameter directive that is not a
map can do anything. From there on, "not seen" becomes "unknown". This also
holds for what earlier sequences left open.

**Fetch check.** Each component has a mark "unchecked" and a mark "maybe checked".

| Command | Effect |
|---|---|
| fetch | sets "unchecked" and clears "maybe checked" for the target |
| image-match, check-content, dependency-integrity | clears both, if the check is certain |
| the same inside try-each, under soft failure or after strict order was switched off | sets "maybe checked" |
| invoke | what is unchecked for the target stays "missing" or "unknown", whatever follows |
| copy, swap | if anything is unchecked, the target becomes unchecked too, and everything unchecked becomes "maybe checked" |

At the end "unchecked" without "maybe checked" is `FetchCheck::Missing`; with it
the answer is `Unknown`. Encryption information on the component or hidden
commands also give `Unknown`. A fetch with an unknown target stays unknown.

copy-params can copy soft failure or strict order. The value is not tracked, so the
unsafe one is assumed.

**Invoke.** Fetch marks do not show that an image is checked at every start. A
separate rule reports an invoke in validate, load or invoke if none of these
sequences had an integrity check before it, on whatever component.

Soft failure is inherited by nested sequences here. The draft lets them start
afresh, so this errs on the side of "unknown".

**Uninstall** is a procedure of its own. Its commands are listed and checked for
form, but what it sets is dropped afterwards. The fetch check covers it alone: a
check in validate does not count for a fetch in uninstall.

## Resource bounds

`Commands` holds 8 levels. `read_map` keeps 32 keys, and at most four of them are
nested (manifest, common part, dependencies, metadata). Every loop consumes input
or ends at a constant. Size estimates are in the README; nothing was measured.

## Threat model

Input is hostile. Covered: truncation, huge lengths, deep nesting, long maps,
duplicate keys in different encodings, bytes hidden after an item, severed
members that differ from their digest (with `sha2`). Not covered: a forged
signature, and a manifest that is well-formed and does something its owner did
not intend.

## Alternatives rejected

- `dress-up` or `suit_validator` as the parser: see the specification.
- Findings while parsing: a policy would then be needed for `parse`.
- A simulator with device state: it answers for one device, not for the manifest.
