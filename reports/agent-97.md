# Report agent-97: rsyncd-config-audit

Date: 2026-12-23. Phase: authoring only. **Nothing was compiled, run or tested.** No repository script and no state-changing git command was used. Written: `crates/embedded-sec-rsyncd-config-audit/`, `specifications/rsyncd-config-audit.md`, `tasks/rsyncd-config-audit.md`, this file. Files were created and changed with the write and edit tools; the licence files were copied from the repository.

**Nobody has reviewed this package independently.**

## Decision

CREATE. No crate in this repository and none found on crates.io reads or judges `rsyncd.conf`. Queries and candidates are in the specification. A negative search is no proof of absence.

## Sources and licence

rsync is under GPL-3.0-or-later. Its source code was not opened. Read: the manual page rsyncd.conf(5) of 3.5.2, compared with the lists of settings and parts of the page of 20 older versions from 3.0.0 on, release notes, `SECURITY.md`, advisories, CVE records. Facts only. Requests used the client name `crate-research/1.0`.

## Result

63 finding codes with the prefix `RSY-`. 36 files, 43 unit tests, 46 integration tests (5 of them property tests), 1 doc test, 1 fuzz target. No runtime dependency.

## Own decisions that a reviewer should look at

1. A module that the policy does not name as public gives Medium for open reading, no list of hosts and no encryption. That is three findings for a normal mirror without a policy, none of them High.
2. All versions except 3.2.8 to 3.2.x and 3.5.2 or later count as vulnerable, 3.5.0 and 3.5.1 with Medium. Fixes in packages of distributions are not known.
3. A module that is switched off gets one Info finding and no other.
4. Letter case in names of settings is ignored, although the manual does not say that rsync does so.
5. Root is assumed to start the daemon.

## Static self-review

All source files were checked by reading for types, borrows, exhaustive matches, unused items and Rust 1.81. The expected results of the tests were traced by hand. A text search found each code in the specification, in the README and in an expected result.

Corrected on the way:

- A byte order mark hid the header of the first module, so that its settings would have counted as defaults. It is now reported and skipped.
- A list of hosts with a variable counted as narrow and made open writing milder. It now counts as very large.
- Limits for patterns and entries were lowered, since long patterns with many stars took too many steps.
- Two expected lines in `tests/login.rs` named the header instead of the empty `auth users` line.

## Not checked

- Anything with a compiler, a running rsync or hardware.
- What rsync does with unknown names, wrong values, `;` lines, repeated settings and repeated modules. The manual does not say; `docs/validation.md` lists the experiments.
- Licences of the two development dependencies: taken from `tasks/AGENT_BRIEF.md`.
- The source of the three client crates `arrsync`, `arrsync-phosphor` and `ftp2mfs`, and results behind the first page of each query.
