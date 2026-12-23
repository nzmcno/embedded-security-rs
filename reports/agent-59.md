# Report agent-59 — mosquitto-config-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, no test, example or fuzz target was
run. No state-changing git commands. Only owned paths were written.

## Decision

| Capability | Decision | Output |
|---|---|---|
| mosquitto-config-audit (P2) | CREATE `embedded-sec-mosquitto-config-audit` | crate, `specifications/mosquitto-config-audit.md`, `tasks/mosquitto-config-audit.md` |

No crate was found that audits `mosquitto.conf`. `mercurio-server` 0.7.2 is the closest: it reads ACL
files in Mosquitto's format, but needs `std`, stops at the first error and does not judge the rules.
The comparison is in the specification. Several crates were judged by their description only.

## Sources

Eclipse Mosquitto 2.1.4 (newest on 2026-12-23), 2.0.23 (both EPL-2.0 OR BSD-3-Clause) and 1.6.15
(EPL-1.0 or EDL-1.0): `conf.c`, the ACL reader and other files listed in the specification, the manual
pages, the migration pages and the ChangeLog. Read for facts, nothing copied. The commit of the tag
1.6.15 was not recorded.

## Choices

- The version is an argument. `Version::Unknown` reports what differs instead of guessing.
- A table with all options of the three versions, so that unknown options are told from irrelevant
  ones.
- Options are assigned to listeners while reading, in the order of the broker. The default listener
  is kept apart, because 1.6, 2.0 and 2.1 differ in when they open it.
- Findings only, no parsed configuration, no text from the input.
- High only for access without a login and for incomplete evaluation. A missing ACL and a rule for
  `#` have the same severity, as have a bridge without TLS and one that does not check the name.
- The README gives an order for closing an open broker that keeps the devices connected.

## Facts that surprised

- 1.6 starts a listener without TLS and without an error if `cafile` or `capath` is missing.
- 1.6 accepts any user name with `allow_anonymous false` if there is no password file or plugin.
- A listener option before the first `listener` opens port 1883 on all interfaces in addition.
- `topic deny` alone opens a topic called `deny`. `pattern deny` does not bind a user with a rule of
  his own. `%u` inside a level is literal since 2.1.
- `password_file`, `acl_file` and `per_listener_settings` are deprecated in 2.1.

## Checks made with tools (text only, no Rust tools)

- The option names in `src/options.rs` were compared with the strings in the three versions of
  `conf.c` (`grep`, `comm`): none missing, none too many (139 entries, 5 other names).
- The 57 finding codes in `src/finding.rs` equal those in the specification and the README. Each one
  occurs in a test.
- The runs of eight characters searched for by `tests/redaction.rs` do not occur in the words of
  `src/finding.rs` and `src/options.rs`.
- Licence files equal the root files (`cmp`). Delimiters are balanced in all Rust files.
- Own files were edited with `sed`, `perl` and one inline `python3` replacement, used as text editors.
  No script of the repository was run.

## Static self-review

Read as compiler and reviewer: imports, exhaustive matches, borrows of the `Reader` fields, const
functions, lifetimes of temporaries, MSRV of the library calls. The expected results of
`tests/{syntax,listeners,bridges,acl,typical}.rs` were worked through by hand against the source.

Fixes made during review:

1. `src/acl.rs`: whether a rule is a single word was decided by comparing contents. `topic write write`
   would have been misread. Now a flag.
2. `src/config.rs`: `plugin_opt_*` was accepted for 1.6, which does not know it. A listener with
   `http_api` was counted as one without ACL.
3. `src/bridge.rs`: `bridge_insecure` was reported with preshared keys and without TLS, where it has no
   meaning.
4. `src/listener.rs`: `cafile` counted as unused with 1.6, which needs it for TLS. Listeners with
   preshared keys count as limited.
5. `tests/listeners.rs`: a repeated array of references to local arrays (E0716). Now constants.
6. `tests/redaction.rs`: two synthetic values contained words of the crate's own messages. Renamed.
7. `THIRD_PARTY_NOTICES.md`: 1.6.15 has an older licence than 2.x.

## Unresolved issues / assumptions

- Nothing compiled. Least certain: coercions of `&[]` and `&format!(..)` in the test tables.
- The behaviour of the brokers was read, not tried. `docs/validation.md` describes a comparison.
- Patch releases other than the three were not read, except for their ChangeLog entries. Versions
  before 1.6 were not studied.
- Not visible: files of `include_dir`, password file, plugins with dynamic security, command-line
  options. `include_dir` is High even if the directory is empty.
- Not checked: some combinations that a broker refuses (bridges with the same name, `psk_file` with
  certificates), most numeric ranges, several narrow rules that together open everything. The full list
  is in the README.
- With an unknown version, a correct configuration for 2.x still gives Medium for a missing `cafile`.
- `src/config.rs` and `src/acl.rs` have no unit tests; the integration tests cover them.
- RAM and flash figures are estimates.
- `proptest` and `libfuzzer-sys`: licences as recorded in the brief, not checked again.

## Registry record

```json
{
  "id": "mosquitto-config-audit",
  "priority": "P2",
  "decision": "CREATE",
  "evidence": [
    "https://docs.rs/mercurio-server/0.7.2",
    "https://crates.io/crates/mercuriod",
    "https://crates.io/crates/kestrel-mqtt",
    "https://docs.rs/mosquitto_dynsec_types/0.0.1",
    "https://crates.io/crates/mosquitto-plugin"
  ],
  "gap": "No crate found audits mosquitto.conf; the closest reads only the ACL file, needs std, stops at the first error and does not judge.",
  "target": "PORTABLE_NO_STD",
  "license_review": "DONE",
  "owner": "agent-59",
  "repo": "https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-mosquitto-config-audit",
  "dependencies": [
    {"name": "proptest", "version": "1", "license": "MIT OR Apache-2.0", "optional": "dev"},
    {"name": "libfuzzer-sys", "version": "0.4", "license": "(MIT OR Apache-2.0) AND NCSA", "optional": "fuzz package only"}
  ],
  "status": "STATIC_REVIEWED",
  "validation": "NOT_RUN",
  "files": 33,
  "tests": "70 authored, not run: 17 unit, 53 integration including 4 property tests; 1 fuzz target"
}
```
