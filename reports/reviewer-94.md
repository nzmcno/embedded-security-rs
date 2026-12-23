# reviewer-94 — miniupnpd-config-audit, package of agent-95

Date: 2026-12-23. First independent review of `crates/embedded-sec-miniupnpd-config-audit`. Method: reading and tracing by hand.
**Nothing was compiled or run**: no cargo, rustc, rustfmt, tests, examples or scripts of the repository, no state-changing git.

| Compile errors | Wrong tests | Compiles (estimate, not a compilation result) |
|---|---|---|
| 0 found | 0 against the old code; 2 kinds of expected values followed errors of the crate (`listening_ip=192.168.1.1/`, version 2.3.10) | about 88 %, after changes in `rules.rs`, `net.rs`, `lines.rs` and `service.rs` |

| Tests (counted by text search) | Unit | Integration | of these property | Doc | Fuzz targets |
|---|---|---|---|---|---|
| before | 37 | 35 | 5 | 1 | 1 |
| now | 40 | 37 | 5 | 1 | 1 |

Sources: miniupnpd 2.3.14 and 22 tags from 1.8 to 2.3.13 (BSD-3-Clause, header of each file checked), its change log and example,
NVD, Debian tracker. The directories for the firewalls and the start script of OpenWrt were not opened. No code, comment or table was copied.

## Fixed

Line numbers are those after the change, in `crates/embedded-sec-miniupnpd-config-audit`.

| Place | Error | Fix |
|---|---|---|
| `src/rules.rs:122` | **too mild (Medium, spelling only):** `allow 0-65535 0/0 0-65535` opens everything in every version. **False alarm:** `deny 0-65535 0/0 0-65535` gave an open end | an address without dots is read as the program does |
| `src/rules.rs:99`, `:164`, `:249` | **too mild:** up to 2.3.9 an empty mask (`192.168.1.0/ `) is `/0`, and short addresses and missing blanks are accepted; the crate did not count such rules | three ways of reading, by version |
| `src/lines.rs:101` | the same without a stated version | an `allow` that only old versions accept counts, a `deny` does not |
| `src/rules.rs:207` | **false alarm:** versions before 2.3.10 ignore the text behind a rule, so `deny … "x"` holds for everybody | the text is left out if such a version is stated; still `UPD-RULE-TEXT` |
| `src/rules.rs:279` | a single quote sign, or a carriage return directly behind the ports, counted as text or made the rule unreadable | read as the program does |
| `src/service.rs:239`, `:258` | **too mild (Medium, unreadable):** `br-lan/`, `br-lan/x` and `192.168.1.1/` are an empty mask, so every sender is at home | `UPD-LISTEN-WIDE`, High |
| `src/service.rs:248`, `:278` | `10.1` and `3g-wan` were taken for names of interfaces | everything that begins with a digit is an address |
| `src/service.rs:162` | **too mild (Medium):** `secure_mode` off, although README and `Severity` define High as ports for other devices | High |
| `src/access.rs:254` | **too mild (Low):** `UPD-ALLOW-OTHER` if programs can ask for other devices | Medium |
| `src/service.rs:137` | **too mild:** 2.3.10 had no finding, but the change log of 2.3.11 names a heap overflow in the UPnP code for IPv6 | limit 2.3.11 |
| `src/service.rs:338` | `min_lifetime=-1` stops the service since 2.3.5, only Low; `max_lifetime=-1` gave a false order | negative numbers are huge |
| `src/finding.rs` | messages for unreadable rules, texts, addresses in `listening_ip` (a build with IPv6 refuses them) | corrected |

New tests: `loose_reading` in `net`; `readings` and `old_versions_ignore_texts` in `rules`; `short_addresses` and
`old_versions_read_rules_differently` in `tests/rules.rs`; more cases in the tests of rules, `listening_ip`, leases, versions and home networks.
Changed expected values: `UPD-SECURE-MODE-OFF` is High in five lists, version 2.3.10 has a finding, `192.168.1.1/` and `br-lan/x` are `ListenWide`.

Documents: README, design, validation, changelog (58 codes, not 59; `reports/agent-95.md` also says 59), notices; in the specification address, mask, text filter, `listening_ip`,
lifetimes, invariant 4 and the corrections of 2.3.11 and 2.3.12.

## Checked, no error

| Subject | Result |
|---|---|
| Compiling under Rust 1.81, all of `src`, `tests`, `examples`, `fuzz` | no error found |
| Lines: 1023 bytes, zero byte, blanks at the end, comments, length of `allow` and `deny` lines | as in `options.c` |
| 52 names, their first versions and build options | agree with all tags |
| `secure_mode`, `enable_upnp`, `enable_natpmp`, `pcp_allow_thirdparty` by version | right |
| Limits of the lifetimes, `clean_ruleset_*`, `ext_ip` with STUN, all protocols off | right |
| Reserved addresses and log levels | the same as in the program |
| Reach of the rules, first fit, no fit means accepted | agrees in the usual builds |
| `compare.rs`: cutting, masks with holes, port 0, ranges up to 65535 | complete and without overlap; at most 36 parts for one cut |
| Limits with 64 rules for single devices | about 100 waiting blocks of 128, about 300 000 comparisons of 1 000 000 |
| `access.rs`: how texts count at each call | on the safe side everywhere |
| Stack: 2560 bytes for waiting blocks | right and stated in the README |
| CVE-2026-5720, CVE-2019-12107 to -12111, CVE-2017-1000494, CVE-2013-2600 | limits agree with the NVD |
| Recommended file of the README | two Info findings, as stated |
| Panics and endless loops | none found |
| Text of the input in an output | none found |

## Open

| Subject | Why |
|---|---|
| PCP before 2.3.11 | the change log names a correction for the size of options; whether it is a weakness is not clear |
| Deleting ranges of ports in secure mode before 2.3.12 | only some builds; named in the README, no finding |
| `port` and `http_port` with different values | two names for one setting, compared only with themselves |
| A rule with a text in a build without regular expressions | the service does not start; the message does not say so |
| More than 64 home networks | `UPD-ALLOW-WIDE` can come without reason |
| A set of rules that is made for it can need more than 128 waiting blocks | gives `UPD-RULES-TOO-COMPLEX`, so nothing is hidden |
| Without a version, a file without `secure_mode` has a High finding | intended: old versions have it off; stating the version removes it |

## Not checked

The code for the firewalls, builds with unusual options, the crates.io searches of the specification, sizes and stack use on a
device, and any behaviour of the running program. The steps are in `docs/validation.md`.
