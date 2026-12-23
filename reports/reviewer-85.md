# reviewer-85 — dbus-policy-audit, package of agent-82

Date: 2026-12-23. First independent review of `crates/embedded-sec-dbus-policy-audit`. Method: reading and tracing by hand.
**Nothing was compiled or run**: no cargo, rustc, rustfmt, tests, examples or scripts of the repository, no state-changing git.

| Compile errors | Wrong tests | Compiles (estimate) |
|---|---|---|
| 0 found | 0 found in the package as it was | high |

| Tests now (counted by text search) | Unit | Integration | of these property | Doc | Fuzz targets |
|---|---|---|---|---|---|
| before | 33 | 39 | 5 | 1 | 1 |
| now | 33 | 42 | 5 | 1 | 1 |

The report of agent-82 gives 34 integration tests and 5 property tests separately; that is the same 39.

Sources: dbus-daemon(1), the D-Bus specification, the `NEWS` files of dbus, dbus-broker 37 (Apache-2.0, licence checked first), its wiki
page "Deviations", the text of its pull request 462, `xmlparser` 0.13.6, the description of the evaluation in `lamco-dbus-tools` 0.4.3,
and the manual of Expat. No source of dbus and nothing of the main branch of dbus-broker was opened.

## Fixed

Line numbers are those after the change, in `crates/embedded-sec-dbus-policy-audit`.

| Place | Error | Fix |
|---|---|---|
| `src/rule.rs:319` | **silent:** an allow with `send_broadcast="false"`, `min_fds="0"`, any `max_fds` or `send_error` lets usual calls pass again, but gave no `DBP-DENY-LIFTED` | each of them is compared by what it means. `deny min_fds="1"` with `allow max_fds="0"` is still no finding |
| `src/rule.rs:303` | **silent:** a deny with `send_type="*"` was not seen as lifted by an allow for method calls | `*` in a deny is no limit |
| `src/rule.rs:112` | **silent:** an allow under `at_console` wins over a deny for a user or group | counts as an allow for more users |
| `src/rule.rs:202`, `:224`, `src/audit.rs:401` | **nearly silent:** `<allow own="*" eavesdrop="true"/>` was `DBP-RULE-CONFLICT` (Medium) and not evaluated. dbus-broker 37 applies it. The same for `min_fds`, `max_fds`, for rules about connecting, and for `send_destination` next to `send_destination_prefix` | `DBP-ATTRIBUTE-MISPLACED`, and the rest of the rule is judged |
| `src/audit.rs:46`, `:638` | **silent:** a file for a service with an element such as `type` counted as a second main file, which hid `DBP-DENY-ORDER`. A main file that was not supplied first gave no hint | only the first such file is the main file; doubt if it comes later |
| `src/audit.rs:638` | wrong report: a deny in `/etc/dbus-1/system.d` behind an allow in `/usr/share/dbus-1/system.d` gave `DBP-DENY-ORDER`, although the includes decide that order | only files of one directory, or without one in their name |
| `src/audit.rs:518` | `send_destination_prefix="org"` without other limits was Medium | High for everybody, Medium for one |
| `src/address.rs:60` | `unix:tmpdir=/tmp` was Low. Since dbus 1.15.2 it is the same as `unix:dir=/tmp` (Medium) | `DBP-PATH-TEMPORARY` |
| `src/xml.rs:237` | **silent:** `US-ASCII` declared, other characters inside; `ISO-8859-2` and higher, which Expat does not know by itself | `DBP-ENCODING-DECLARED` |
| `src/finding.rs:319` | the text said that dbus before 1.14 ignores `send_destination_prefix`. No source says so | "not known before" |

Tests: new are `an_attribute_without_a_meaning_does_not_hide_the_rule`, `a_deny_is_lifted_in_many_spellings` and
`files_of_different_directories_keep_their_order` in `tests/rules.rs`; more cases in `order_of_files`, `a_later_rule_wins`, `prefixes`,
in `tests/settings.rs`, and in the unit tests of `rule`, `value`, `xml`, `address` and `input`. Two expected values in `kinds` were
changed because the behaviour changed.

Documents:

- **Missing `deny own="*"` or `deny send_type="method_call"`** (open point of the author): no finding is needed. What no rule allows is
  denied, in dbus-broker 37 by its source, in dbus-daemon according to `lamco-dbus-tools`. The manual does not say it. README, design,
  validation and specification now say so.
- README: the account in `<policy user=...>` must exist before the bus reads the file; programs that run as root need a rule as well;
  what the order of the files means; more limitations.
- Specification: default without rules, which combinations dbus-broker ignores and which it applies, `tmpdir`, encodings.

## Checked, no error

- `xmlparser` 0.13.6: the functions used exist as used; repeated attributes, tags that do not match, missing ends and entities are
  not checked there and are checked here.
- Version numbers against the release notes: `send_broadcast`, `min_fds` and `max_fds` 1.11.18; `send_destination_prefix` 1.13.12.
- Order of the contexts, mandatory policies, denies with an interface, `own_prefix`.
- Redaction: no text of the input in findings, `Debug` or `Display`. The new texts have no run of characters that the test forbids.
- The estimate of the stack (about 7 KB, 11 KB with a copy) is plausible. The changes add nothing worth mentioning.
- Licence files are the same as in the root. No text or code was found to be copied.

## Open

1. An allow that lifts only a part of a deny, or only together with others, gives no finding. The same for two names of one service.
2. Denies by `receive_interface` miss messages without an interface, like those by `send_interface`, but have no finding.
3. A deny and a later allow for replies, both with `*_requested_reply="true"`: expected replies pass, no finding.
4. What dbus-daemon does with `eavesdrop` or `min_fds` next to `own`, or with both kinds of destination, is not known.
5. If the main file is not supplied first, `DBP-DENY-LIFTED` between it and an earlier file can be wrong.
6. A relative include is compared by the end of the path only.
7. `DBP-MISLEADING-CHAR` does not know some rare invisible characters, such as the tags from U+E0000.
8. A usual main file can still have `DBP-INCLUDE` and `DBP-LIMIT-HIGH`, if not all files are supplied or its limits are very high.
9. `tasks/dbus-policy-audit.md` still says "39 integration tests" and "no independent review yet"; it was not in my assignment.
10. Nothing was compared with a running bus. The steps are in `docs/validation.md`.
