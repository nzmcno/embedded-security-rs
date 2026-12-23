# Design

The full specification, with evidence and format facts, is
`../../../specifications/boot-log-posture.md`. This file records the design choices.

## Problem

Turn supplied console lines into bounded facts without overstating what a log can show.

## Non-goals

Proof of a security state, device access, chunk framing, chips other than ESP32-S3, storing
line text.

## Structure

| Module | Role |
|---|---|
| `clean` | escape and noise removal into a 256-byte buffer |
| `prefix` | level, timestamp, tag, message |
| `scan` | checked number and token scanners |
| `rules` | pattern table with citations, message parsers |
| `fact`, `text` | fact types, bounded sanitized text |
| `stage` | stages and confidence caps |
| `analyzer` | boot tracking, fact store, finding triggers |
| `finding` | codes, severities, report |

## Decisions

1. **Confidence is a minimum of caps** (stage, boot, pattern basis), so each rule can be
   reviewed alone and none can raise what another lowered.
2. **`Handoff` is a stage of its own.** The bootloader reports Secure Boot and flash
   encryption after "Loaded app from partition". An application with silent start-up is
   indistinguishable there, which is why security claims stop at medium.
3. **The caller states whether the capture began before reset.** Without that, even the
   first ROM line may come from a running application.
4. **Only claims of at least medium confidence count as "reported".** Otherwise the
   application could clear `BLP-001` by printing one line.
5. **"Not reported" is judged per boot**, so one fake or unusual boot does not hide another.
6. **Findings are raised while reading**, not derived from stored facts, so a full fact store
   loses detail but no finding. Equal facts share one slot with a counter, which keeps boot
   loops from filling the store.
7. **Noise does not move the stage.** Line noise is common and says nothing about who prints.
   An attacker gains nothing: text printed right after the hand-off is ambiguous anyway.
8. **Truncated lines yield no facts**, because a cut number is wrong rather than missing.
9. **The level letter is not checked** against the source: levels changed between versions,
   and an imitation would copy it.
10. **Prefix and escape handling is duplicated** from `embedded-sec-log-normalize` in spirit
    (independently written), to keep the package free of path dependencies.

## Public API

`BootLogAnalyzer`, `AnalyzerConfig`, `CaptureStart`, `FactRecord`, `Fact` and its enums,
`LineStats`, `Report`, `Finding`, `Evidence`, `FindingCode`, `Severity`, `Stage`,
`Confidence`, `Citation`, `Basis`, `Emitter`, `citations()`, `Text`, `MAX_LINE`.

## Invariants

See the specification. The property tests check the counters, capacity and confidence rules.

## Resource limits (estimates)

Constant memory; O(line length + rules + `FACTS`) per line.

## Error model

No fallible operation: any bytes are valid input. Degradation shows in `LineStats` and
`BLP-016`.

## Dependencies and features

None at run time. `alloc` and `std` have no effect today.

## Threat model

Hostile application and hostile bytes are in scope; a hostile bootloader or ROM is not.

## Open questions

- Which messages does a real ESP32-S3 ROM print in download mode? `waiting for download` is an
  assumption.
- Should a caller be able to add patterns for vendor bootloaders?
