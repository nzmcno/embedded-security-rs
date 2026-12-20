# Contributing

- Follow `../../standards/` (architecture, API, embedded, security, testing, licensing, delivery).
- Contributions must be your own work or under a compatible permissive license; do not paste code from GPL tools or restricted standards. ESP-IDF sources (Apache-2.0) may be read for facts; cite them, do not translate code.
- Add tests for every behaviour change, including malformed-input cases and a non-disclosure check when output types change.
- Test fixtures must be synthetic; compute CRCs with the crate's own functions rather than hard-coding unverifiable values.
- By contributing you agree your contribution is dual-licensed under MIT OR Apache-2.0.
