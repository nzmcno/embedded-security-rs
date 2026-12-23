# Report agent-69 — systemd-unit-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only
owned paths were written; downloads went to the session scratchpad.

## Decision

| Capability | Decision | Output |
|---|---|---|
| systemd-unit-audit (P2) | CREATE `embedded-sec-systemd-unit-audit` | crate, `specifications/systemd-unit-audit.md`, `tasks/systemd-unit-audit.md` |

Ten crates.io searches and one web search gave parsers, editors and generators, two tools that check validity
(`systemd-lsp`, `systemd-linter`) and one that audits the running PC (`pledgeshield`). `systemd-analyze security` rates
restrictions with a number, but not what is started. None was found that works without `std` on supplied text.

## Sources

- Read as documentation: manual pages and `docs/ENVIRONMENT.md` of systemd 263, systemd.service(5) of version 251,
  agetty(8), login(1). The last three through summaries of a web fetch.
- Read as source code: parts of `systemd-lsp` (MIT), `pledgeshield` (MIT) and `systemd-linter` (MPL-2.0).
- **Not opened:** the source code of systemd. Four of its unit files were read, not copied.

## Decisions the task left open

- Order of the files and activation are inputs. A unit that nothing starts gives at most Low for what it does.
- A shell counts as access only if it has a terminal or a socket. systemd connects `/dev/null` by default.
- Missing protections are Info, cancelled ones Medium. No score.
- If a part of the text was not evaluated, all protections are "unclear".
- The rules for commands are a **changed copy** of `embedded-sec-init-service-audit`, not a dependency. The parts are
  listed in `docs/design.md`; `tests/agreement.rs` holds names and results. Nothing compares the packages automatically.
  A shared package would be better if a third user appears; that is for the coordinator to decide.

## Static self-review

The author wrote and reviewed the code, so an independent review is needed. The expected results in `tests/` were traced
by hand. Text searches (no project code was run) showed that all 61 finding codes are in the README, that no code in the
documents is unknown, that the tables of `src/program.rs` equal those of the other package apart from the terminal mark of
`cttyhack` and `openvt`, and that both licence files equal the root copies.

## Unresolved issues and assumptions

- Not in the manual, assumed from general knowledge and not checked: blanks in front of comments, even numbers of
  backslashes, blanks behind a backslash, byte order mark, letter case and short forms of yes and no, lines that are not
  UTF-8, quotes inside a word. Most give `SUA-LINE-UNCLEAR`, `SUA-TEXT` or `SUA-UNCLEAR`; the byte order mark and the
  spellings of yes and no do not.
- Not described for each key: that the last value counts, what an empty value does, that lists of
  `RestrictAddressFamilies` and `SystemCallArchitectures` add up. The table in the specification marks this.
- Misspelt settings are not reported, except for other letter case or the wrong section.
- Secrets are found by name, so there are misses and false alarms.
- Severities, lists of names and writable places are the author's judgement.
- Stack use (about 6 KiB) and report size are calculated, not measured. rustfmt was not run.
- The licences in the comparison are those shown by crates.io; those of `bashrs` and `systemdlint` were not checked.
