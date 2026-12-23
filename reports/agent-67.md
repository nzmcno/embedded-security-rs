# Report agent-67 — snmpd-config-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only
owned paths were written; downloads went to the session scratchpad.

## Decision

| Capability | Decision | Output |
|---|---|---|
| snmpd-config-audit (P2) | CREATE `embedded-sec-snmpd-config-audit` | crate, `specifications/snmpd-config-audit.md`, `tasks/snmpd-config-audit.md` |

The SNMP crates found are codecs, clients or agents. The closest tool is a Python program on GitHub
(`bx1mdhz/snmp-config-security-auditor`), judged by its README; its licence was not checked.

## Sources

- net-snmp v5.9.5.2, commit 319bbd0bb36547992c0e1302fef278c6f49d0c80, read as source and manual pages, not copied. The
  files are listed in the specification. Licence: BSD-style, `COPYING` read in part.
- Published names `public` and `private`: `snmpd.examples(5)` and `FAQ` of the same version.
- CISA alert of 2017-06-05 for the advice to use SNMPv3 with encryption.
- **Not readable:** the pages of CERT CA-2002-03 (404) and a Cisco page (403). Not cited.

## Facts that differ from what one may expect

- `rouser NAME` asks for authentication only.
- A wrong line does not stop snmpd. A mistake in `agentaddress` does.
- A comment after `view ... OID` is read as a mask and makes the line invalid. After `master agentx` it switches AgentX
  off.
- `disableSNMPv1` works only under `[snmp]`.
- `authaccess` expects `-s MODEL` after the group, other than its manual page says.

## Decisions the task left open

- The caller states which file it is: `Input::Config` or `Input::Persistent`.
- Access is over-reported on purpose: first match, contexts, exclusions and disabled versions do not silence a finding.
- `related` names the access line that opens a chain.
- `Findings::contains` returns `Option<bool>`, because a dropped finding may be of that kind.
- Walks over the text instead of tables, with a common budget of 8,000,000 bytes and a High finding if it is used up.

## Static self-review

The author wrote and reviewed the code, so an independent review is still needed. All modules were read again as a
compiler would, and the expected results in `tests/` were traced by hand. Text searches showed that all 57 finding
codes are in the README and in the tests (the work limit by its kind) and that both licence files equal the root
copies. The keywords of agent and library were compared with the names registered in the source by `grep`.

Changed on the way:

1. Three keywords were missing (`pload`, `sendmail_queue_t`, `sendmail_stats_t`).
2. `master` with other text (`AgentX`, or a comment behind the value) was silently taken as off. It is reported now.
3. The same community in `rocommunity` and `rocommunity6` was reported as repeated, although the lists are separate.
4. Findings that say "nothing completes this line" could appear only because the work limit was reached.
5. A test expected `SHA9`-like behaviour for `SHA3`, which is a valid short form of `SHA384`.
6. The property test used a name that starts with a hexadecimal digit, which matters in a view mask.

## Unresolved issues and assumptions

- A `group` line with the model `any` and a name from `com2sec` is judged for the community only.
- Access chains across several files are not found. Names that snmpd makes itself (`comm1`) are not followed.
- `setEvent`, `monitor`, `sourceFilterType`, `override`, `logmatch` and others are known and not judged.
- Behaviour of versions other than 5.9.5.2 was not checked, apart from the note about `extend` in `NEWS`.
- Severities are the author's judgement. Stack use is calculated, not measured. rustfmt was not run.

## Deviation from the brief

Once, early in the research, a one-line `python3 -I -c` was used to print an answer of the crates.io API. It read no
project code and wrote no file. The brief forbids scripts.
