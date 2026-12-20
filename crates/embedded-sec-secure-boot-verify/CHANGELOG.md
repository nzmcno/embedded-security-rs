# Changelog

## 0.1.0 — unreleased

- Initial experimental source: RSA-3072-PSS (`rsa` 0.9.10) and optional ECDSA P-256 (`p256` 0.13.2)
  verification of ESP Secure Boot v2 signature blocks; key-digest / eFuse comparison; trusted-slot
  selection over a signature sector; streaming `ImageHasher`; block assembly helpers; Wycheproof
  known-answer tests. Not compiled, tests not run, hardware compatibility unverified.
