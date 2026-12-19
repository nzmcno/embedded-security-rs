# Changelog

## Unreleased

- Fuzz target `sha256sum_lines` now checks a full round trip: re-parsed
  names and digests match the manifest in order, and re-serializing the
  re-parsed manifest is byte-identical (was: line count only; raised by
  reviewer-13). Not run.

## 0.1.0 — unreleased

- Initial experimental source: `Manifest<N>`, `Entry`, `ArtifactKind`,
  `Sensitivity`, `Rfc3339`, canonical JSON writer, `sha256sum` writer and
  strict parser, `SliceWriter`, constant-time verification, optional
  `self_digest` (`sha2` feature).
- Dependencies pinned to the Rust 1.81-compatible line: `subtle` 2.6,
  `sha2` 0.10.
- Not compiled, tests not run, hardware compatibility unverified.
