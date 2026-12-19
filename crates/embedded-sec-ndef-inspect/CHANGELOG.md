# Changelog

## Unreleased

- Follow-up (followup-01): `ControlTlv::size_units()` interprets the size octet (0 means 256 lock bits / reserved bytes, per the Type 2 Tag specification as paraphrased by nfcpy) and `ControlTlv::lock_bytes()` returns `ceil(size_units / 8)`. `size()` still returns the raw octet.
- Follow-up (followup-01): `Tlv::has_non_minimal_length()` reports a 3-octet length below 0xFF (non-minimal encoding). Such TLVs are still accepted; this is an observation, not an error. Additive API only.

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- NDEF record parser and bounded iterator; message structure validation (MB/ME, chunking, TNF rules, trailing bytes).
- Text, URI and Smart Poster RTD views; URI prefix table 0x00–0x23.
- Type 2 Tag TLV walker, `find_ndef_message`, Lock/Memory Control decoding.
- Policy findings: non-HTTPS / missing scheme, IP-literal host, userinfo, long URI, reserved prefix, control characters, invalid UTF-8, Text checks, Smart Poster checks, watch-listed media types, external type allow-list.
- Static review (reviewer-11): `ControlTlv` docs corrected — the Lock Control page-control high nibble is `log2(bytes locked per lock bit)`, not a byte count. No API change.
