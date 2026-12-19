# Changelog

## Unreleased

- Property tests draw strings from the full `char` range (`text()`) and from
  escape/sanitise-only characters (`hostile_text()`: C0 controls, DEL, NEL,
  quote, backslash, bidi overrides). `any::<String>()` alone is `\PC*` and
  never produced control characters; raised by reviewer-15. JSON round trip
  also asserts no raw U+0000..U+001F in output. Not run.

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Validated streaming `JsonWriter`, minimal `CborEncoder`, `TableWriter`, `Scalar`, `SliceWriter`.
