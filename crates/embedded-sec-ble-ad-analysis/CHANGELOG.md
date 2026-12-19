# Changelog

## Unreleased

- Follow-up (followup-01): hand-written `Debug` for `beacon::IBeacon` (proximity UUID, major and minor printed as placeholders), `beacon::EddystoneFrame` (UID namespace/instance and EID as placeholders, encoded URL as a length), `UuidList` and `UuidIter` (width and count only). `Summary`, `Beacon` and `Classification` `Debug` output is redacted through these. Tests assert identifier values do not appear. `impl<'a> AdIter<'a>` is now `impl AdIter<'_>` (`clippy::needless_lifetimes`). Only the `Debug` output format changed; no other API change.

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Static review (reviewer-02): fixed `data::tests::uri_scheme_code` fixture (Length octet 0x0A declared one octet more than present; added the missing `t` so the payload is `//x.test`).
