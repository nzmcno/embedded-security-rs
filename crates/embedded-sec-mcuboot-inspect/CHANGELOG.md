# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Image header, protected and unprotected TLV area with the walk of MCUboot v2.5.0, slot trailer for
  alignments of 8, 16 and 32.
- Findings with stable codes, state at the next boot, fuzz target.
- No signature or hash verification.
- Independent static review. `SWAP_INTERRUPTED` is raised only for the primary slot. New finding
  `RECORD_COVERS_ITSELF`; `SignaturePresent` needs a signature with a possible place and length.
  `NextBoot` is `Undetermined` for a request without an image and for a bad magic outside swap modes.
- `Flag::Bad`, `SwapType::Unknown`, `Finding::SwapTypeInvalid` and `Finding::TlvAreaMissing` no longer carry bytes
  from the input, and the alignment of a valid magic locates the trailer fields, so that key bytes cannot show up.
