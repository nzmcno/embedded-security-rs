# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `LineFramer<N>`: streaming line framer (LF, CRLF, CR, NUL, any-newline, custom byte),
  truncate/split overflow policies, pull (`poll`) and callback (`feed`) APIs, `flush`,
  sequence numbers, chunk timestamps, byte-class diagnostics and a labelled baud-mismatch
  heuristic.
- `Redaction`: bounded literal-prefix value masking applied before records are emitted.
- `TrafficMonitor`: idle gaps, clock regressions, tumbling-window burst rate.
- `SlipDecoder<N>`: independent RFC 1055 streaming decoder with error reporting and resync.
- `CobsDecoder<N>` (feature `cobs`): bounded wrapper over `cobs` 0.4's streaming state machine.
