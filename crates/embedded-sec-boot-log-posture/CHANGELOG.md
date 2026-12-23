# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Independent review: a boot that ends right after the ROM output is judged for `BLP-001` and
  `BLP-002`; a claim printed before a bootloader banner no longer counts for the boot the banner
  opens; `FlashEncryptionMessage::EnableFailed` with three patterns; `CaptureStart::BeforeReset`
  documented more strictly; limitations corrected.
- `SecurityControl::UnusedDigestSlot`: both ESP-IDF warnings about un-revoked Secure Boot key digest slots
  raise `BLP-008`.
