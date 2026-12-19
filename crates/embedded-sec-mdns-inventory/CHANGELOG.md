# Changelog

## Unreleased

- Changed (followup-03): `ObserveSummary::cache_flush_records` now counts only
  records of responses (QR = 1), over the answer, authority and additional
  sections, as RFC 6762 §10.2 defines the cache-flush bit only for responses.
  Known-answer or probe records in queries no longer increment it. Inventory
  behaviour is unchanged. Not compiled, tests not run.

## 0.1.0 — unreleased

- Initial experimental source: bounded mDNS message reader (compression loop
  protection, 16-jump limit, 255-octet names), PTR/SRV/TXT/A/AAAA extraction,
  cache-flush and unicast-response bits, DNS-SD TXT attribute iteration,
  bounded `Inventory<N>` with TTL expiry and goodbye handling, typed findings.
- Not compiled, tests not run, hardware compatibility unverified.
