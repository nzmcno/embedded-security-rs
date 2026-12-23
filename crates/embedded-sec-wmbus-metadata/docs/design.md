# Design

Facts, sources and the comparison with other crates are in `../../../specifications/wmbus-metadata.md`. This
file explains the choices in the code.

## Problem

Say how well a received Wireless M-Bus telegram is protected, without a key and without reading it.

## Non-goals

Radio access, sending, decryption, keys, checks of authentication codes, readings, conformity with a
standard.

## Modules

| Module | Task |
|---|---|
| `framing` | length, CRCs, a cursor that skips the CRC bytes |
| `address`, `link`, `ell`, `afl`, `tpl` | one layer each |
| `report` | order of the layers, judgement, findings of one frame |
| `finding` | codes, severity, fixed list |
| `tracker` | comparison over time |
| `pseudonym` | tokens (feature) |

## Choices

- **No buffer for format A.** The CRCs lie between the data bytes. `Cursor` maps a logical position to the raw
  position, so nothing is copied.
- **All or nothing with CRCs.** One wrong CRC, and nothing of the frame is reported. A damaged header could be
  read as another security mode or another meter.
- **The caller states the framing.** `probe_framing` only answers if the CRCs prove it. If the caller says that
  the CRCs were removed but they are there, the frame is not judged.
- **`Protection` is an enum and not a number.** `Unknown` has a reason. There is no function that answers
  "secure: yes or no".
- **Partly encrypted counts as weaker than obsolete.** The clear part needs no attack at all.
- **Filler behind the encrypted part is not data.** Bytes `2F` disclose nothing, so they raise no finding. The
  extent is still reported as it is stated.
- **Encryption by the extended link layer hides the rest.** An authentication code could be inside. The
  judgement says so and does not claim that there is none.
- **TLS** counts as protected only if the data consists of complete records of type 23 (application data) and
  the protocol type is "TLS records". One byte with the value 23 is not enough.
- **Whole blocks.** Modes 5 and 7 can only give whole blocks. Another length contradicts the statement
  "encrypted", so the frame is not judged.
- **One message counter per key.** A meter keeps a counter for each key. The tracker holds two per meter. A
  third key replaces the first one, which is a gap that a forger can use.
- **Status byte** only for frames from a meter. In the other direction the byte means something else.
- **No eviction in the tracker.** With eviction, forged frames could push out a real meter unnoticed. Without
  it, they can fill the tracker, but known meters stay and the outcome says that it is full.
- **After a number went back, the new value counts.** Otherwise a meter with a new key would raise the finding
  for ever. The price: after a replay, the next real frame looks like normal progress.
- **Fingerprint.** To tell "the same frame again" from "the same number, other data", the tracker keeps a 64-bit
  FNV-1a value of the data. It is not cryptographic. A forger can build a collision; the finding for reuse
  would then be missing. The value never leaves the crate and `Debug` hides it.
- **Context of session numbers.** The start value of the counter mode contains the control field without the
  repeater bits (second-hand). Frames with different control fields are therefore not compared.

## Invariants

- `Report::protection` always has a value. `Unknown` always comes with a finding.
- `Cursor::pos` never passes `Cursor::end`.
- Positions stay below 290, so the arithmetic in `Body::byte` cannot overflow.

## Threat model

See the specification. Input is hostile. A finding is not a proof.

## Open questions

- Layout and rules of modes 8 and 9 (EN 13757-7 was not read).
- Extended link layer with CI 86.
- Whether real receivers often deliver format B without CRCs and with the length byte from the air.
