---
name: test-authoring-only
description: Write unit, integration, property and fuzz tests without executing them during the authoring phase. Use whenever adding tests.
---

# Test authoring only

## Inputs
- Public API; specification acceptance cases; `standards/testing.md`.

## Procedure
1. Unit tests per module; integration tests in `tests/` via the public API only.
2. Cover: valid minimal input, malformed/truncated input, boundaries (0, 1, max-1, max, max+1), unknown enum values, overflow, capacity exhaustion, round trips.
3. Known answers only from cited public specifications or hand derivation shown in a comment. Never invent expected outputs.
4. Property tests with `proptest` (dev-dependency) for never-panic and round-trip invariants.
5. Fuzz harnesses (`fuzz/`, excluded from the workspace via an empty `[workspace]` table) for byte parsers.
6. Write the commands to run later in `docs/validation.md`; state `Validation: NOT_RUN`.

## Outputs
- Test files and documented commands.

## Stop conditions
- Do not run cargo, rustc or any test. Do not report pass/fail, coverage or timing.
