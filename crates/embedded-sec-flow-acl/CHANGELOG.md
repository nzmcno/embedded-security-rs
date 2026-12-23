# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- First-match `RuleSet<N>` evaluation over `Flow` tuples; fail-closed handling of hidden ports and protocols.
- Pairwise rule-set analysis with codes `FACL-001` to `FACL-007`.
- Rule text parser with line and column errors.
- Review: a carriage return outside a CRLF line ending, other line breaks that are not LF, control characters
  except TAB, and Unicode bidirectional controls are rejected (`ParseErrorKind::MisleadingCharacter`); a comment
  could hide a deny rule behind them.
