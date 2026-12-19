# Contributing

1. Read [AGENTS.md](AGENTS.md) and everything in [`standards/`](standards/).
2. New capability: open a research note (`templates/research/`), record evidence that existing crates do not cover it, then write a specification (`templates/specification/`) before code.
3. New package: start from `templates/crate/`; keep it self-contained under `crates/embedded-sec-<capability>/`.
4. Every change ships tests (unit, integration, malformed-input, boundaries). During the current authoring phase tests are written but not executed; do not claim results you have not observed.
5. Do not paste code from GPL-licensed tools or restricted standards. Cite specifications and paraphrase.
6. Never commit real captures, device identifiers, credentials, private URLs or company data.
7. No CI workflows in this phase.

By contributing, you agree that your contributions are dual-licensed under MIT OR Apache-2.0 without additional terms.
