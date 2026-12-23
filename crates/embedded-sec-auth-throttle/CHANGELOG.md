# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `Throttle<B>`: attempts are counted before the credential check; `PendingWrite` releases the `Permit` after the
  state was stored.
- Doubling or table delays, lockout with administrative reset, global policy over all buckets, optional total limit.
- Record format version 1 (128 bytes, CRC-32, sequence number), two-slot decoding, explicit `Recovery`.
- Presets after NIST SP 800-63B-4, sections 3.2.2 and 3.2.10; `guesses_within` for judging a PIN length.
- After the independent review: corrected the claim that uptime going backwards never shortens a wait; documented the
  write order after a recovery (also in the example), the count after `LongestDelay`, and limits for unknown user names
  and for a PIN shared by several buckets.
