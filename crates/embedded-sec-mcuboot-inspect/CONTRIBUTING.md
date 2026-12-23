# Contributing

- Follow `../../standards/` (architecture, API, embedded, security, testing, licensing, delivery).
- Contributions must be your own work or under a compatible permissive license; do not paste code from GPL tools or restricted standards.
- Never commit a real firmware image, slot dump or signing key, not even as a test fixture. Build images in `tests/common/mod.rs`.
- Add tests for every behaviour change, including malformed-input cases.
- By contributing you agree your contribution is dual-licensed under MIT OR Apache-2.0.
