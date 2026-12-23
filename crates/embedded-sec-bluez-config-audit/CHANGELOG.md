# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of `main.conf`, `input.conf` and `network.conf` of BlueZ 5.22 to 5.88 with defaults by release, refused values, lines without effect and malformed files, fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- Static review: pairing without an agent is reported as the default before 5.51, and `AlwaysPairable` counts only since 5.51. Refused numbers of 5.67 to 5.69, `Experimental` from 5.62 to 5.64, the default of `Encryption` in `[CSIS]` from 5.67 to 5.70, and `Encoding` in the first section are judged as BlueZ and GLib do it.
