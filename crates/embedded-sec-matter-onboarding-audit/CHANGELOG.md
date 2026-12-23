# Changelog

## 0.1.0 — unreleased

- Initial experimental source: QR payload and manual pairing code decoding, passcode redaction, policy findings, test-only encoder, fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- Independent static review: the redaction tests also search for the code text, the packed payload and the manual code digits as byte lists. Documentation corrections; no change in library behaviour.
- QR payload versions other than 0 are a decoding error (`MOB-E-QR-VERSION`) instead of the finding `MOB-QR-VERSION`; `QrPayload::version` removed.
