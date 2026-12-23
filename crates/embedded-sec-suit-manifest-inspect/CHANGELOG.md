# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `parse`: describes a SUIT envelope (draft-ietf-suit-manifest-38, with trust domains and update management): authentication blocks, manifest fields, components, severed members, command sequences.
- `assess`: 65 findings with stable codes; optional policy for forbidden commands and the lowest sequence number.
- Feature `sha2`: compares the digests of the manifest and of severed members.
