# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of RAUC's `system.conf` and of a bundle manifest, with keys and defaults of RAUC 1.0 to 1.15.2: signers, revocation, formats, older versions, boot loader, slots, handlers, streaming, artifacts, secrets in the text; fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- Independent static review: repeated keys are High, also with equal values; `check-purpose=any` is Medium; a class with one slot that can be started and others that cannot is reported; `key[de]` before the first group is a syntax error.
