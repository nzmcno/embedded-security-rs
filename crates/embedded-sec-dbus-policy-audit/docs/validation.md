# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example audit_texts
cd fuzz && cargo +nightly fuzz run audit_files -- -max_total_time=300
```

## Comparison with a real bus

On a test machine or in a container, with a bus of its own, never with the system bus of a device in use. Use dbus-daemon and dbus-broker, and note the versions.

1. Start the bus with the quiet main file of `tests/common/mod.rs` (other user and path). It must start.
2. For each text of `tests/format.rs` with `SYNTAX`, `ENTITY`, `NOT-BUSCONFIG`, `ELEMENT-UNKNOWN` and `ATTRIBUTE-UNKNOWN`: does the bus refuse it, skip the file, or skip a part?
3. The same for `RULE-CONFLICT`, `MEMBER-ALONE` and `VALUE` in `tests/rules.rs`.
4. A misspelled attribute next to `send_type="method_call"`: which calls pass?
5. `<deny send_destination=... send_interface=.../>` behind an allow for the destination: does a call without an interface pass?
6. Blanks around the text of `user` and `auth`, a comment inside of `listen`, CDATA.
7. A bus with only `<allow user="*"/>`: may a user own a name or send a method call? Expected: no.
8. `unix:tmpdir=` on Linux: is the socket abstract? Expected: only before dbus 1.15.2.
   - `<allow own="*" eavesdrop="true"/>`, the same with `min_fds`, and `send_destination` next to `send_destination_prefix`: does the bus refuse, ignore or apply the rule?
   - `<allow send_destination=... max_fds="0"/>`, the same with `send_broadcast="false"` and with `send_error=...`, behind a deny for the destination: does a method call pass?
   - The declared encodings `ISO-8859-1` and `ISO-8859-15`: is the file read?
9. Compare the results of `lamco-dbus-tools` for the same rules.
10. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

33 unit tests, 42 integration tests (5 of them property tests), 1 doc test, 1 fuzz target.

- `src/value.rs`: references, comments and CDATA inside of texts, lengths, names, prefixes, numbers.
- `src/xml.rs`: elements, prefixes, errors, encodings, nesting.
- `src/text.rs`: encodings, misleading characters and their neighbours, secrets, comments.
- `src/item.rs`, `src/walk.rs`: names, places, what is left out.
- `src/rule.rs`: kinds of rules, values, for whom they are, which attributes cover others, order, limits.
- `src/address.rs`, `src/input.rs`: sockets, network addresses, temporary places, includes, `Debug`.
- `src/finding.rs`: messages, full list.
- `tests/rules.rs`: every finding about rules, for everybody and for one user, attributes without a meaning next to others, denies that are lifted in several spellings, order in one file, between files and between directories, session bus.
- `tests/settings.rs`: addresses, authentication, user, type, limits, paths, AppArmor, includes, number of files.
- `tests/format.rs`: encodings, broken XML, entities, declarations, elements and attributes without a meaning, nesting, characters, secrets, comments.
- `tests/typical.rs`: the typical texts of the README and the texts of the example.
- `tests/redaction.rs`: output for intact, truncated and damaged texts and for values under other names, searched for every run of eight characters of the values.
- `tests/properties.rs`: no panic on arbitrary bytes and pieces, lines in range, consistent counts, a cut file always has a finding, a rule for everything is never overlooked, output independent of names.
- `fuzz/fuzz_targets/audit_files.rs`: two files, both kinds of bus, lines in range and consistent counts.

Every finding code occurs in the expected results. All of them were worked out by hand.

## Static review

Self-review by the author, agent-82, 2026-12-23: see `reports/agent-82.md` in the repository.

## Static review (independent)

reviewer-85, 2026-12-23. Reading only; nothing was compiled or run. Details with file and line: `reports/reviewer-85.md` in the repository.

**Checked:** all source files as a compiler would read them, with `xmlparser` 0.13.6 next to them; the policy language against dbus-daemon(1), the specification, the release notes, dbus-broker 37 and the description in `lamco-dbus-tools`; the expected results of the tests, traced by hand; redaction; the advice and the estimates in the README; sources and licences. No compile error and no wrong expected result was found in the package as it was.

**Fixed, each code change with a test:**

1. Allows that lift a deny without a finding: with `send_broadcast="false"`, `min_fds="0"`, any `max_fds` or `send_error`; behind a deny with `send_type="*"`; and in a policy with `at_console` for a deny about a user or group.
2. `<allow own="*" eavesdrop="true"/>` and similar rules were left out as contradictory, with a Medium only. dbus-broker 37 applies them. Now judged. The same for `send_destination` with `send_destination_prefix`.
3. A file for one service with an element such as `type` was taken for a second main file, which hid `DBP-DENY-ORDER`.
4. A later deny in another directory gave `DBP-DENY-ORDER`, although the includes decide that order.
5. A main file that was not supplied first gave no hint about the order.
6. `send_destination_prefix="org"` without other limits was Medium. Now High.
7. `unix:tmpdir=/tmp` was Low. Since dbus 1.15.2 it is the same as `unix:dir=/tmp`, which is Medium.
8. A file that declares `US-ASCII` and has other characters gave no finding, nor did `ISO-8859-2` and higher, which Expat does not know by itself.
9. The text of `DBP-PREFIX` said that versions before 1.14 ignore the attribute. No source says that.
10. README: missing general denies are harmless; the account of a policy must exist first; root needs a rule too; more limitations.

**Open:**

- An allow that lifts only a part of a deny, or together with others, gives no finding. The same for two names of one service.
- Denies by `receive_interface` have the same gap as those by `send_interface`, but no finding.
- An allow with `send_requested_reply="true"` behind a deny with the same attribute lets expected replies pass and is not reported.
- What dbus-daemon does with the rules of point 2 is not known.
- If the main file is not supplied first, `DBP-DENY-LIFTED` can be wrong.
- A relative include is compared by the end of the path only.
- `DBP-MISLEADING-CHAR` does not know some rare invisible characters, such as the tags from U+E0000.
