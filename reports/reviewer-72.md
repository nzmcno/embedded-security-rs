# reviewer-72 — dnsmasq-config-audit

Date: 2026-12-23. Method: reading and tracing by hand. No cargo, rustc, rustfmt, tests, examples or project scripts were run; no
state-changing git commands. Downloaded documentation was compared with `grep`, `awk`, `comm` and `pandoc`. The compile statement
is an **estimate**.

| Package | Scope | Compile errors | Logic errors fixed | Compiles (estimate) |
|---|---|---|---|---|
| embedded-sec-dnsmasq-config-audit | all, and `specifications/dnsmasq-config-audit.md` | 0 found | 10 | high |

## Licence

dnsmasq is GPL. Its source code was not opened. README, specification, sources, docs and tests were compared with the manual, both
changelogs and the example configuration file by runs of six words. Shared are only lists of option names, addresses and one short
marked quotation. **Nothing had to be rewritten.** This is not legal advice.

The assignment says that the author read the example file. The author's report, README and specification say that it was not
opened. I could not settle this. The documents now name the reviewer as the one who compared facts with it.

## Fixed

Paths are below `crates/embedded-sec-dnsmasq-config-audit/`.

1. `src/reader.rs:228`, `src/exposure.rs:364`: `local-service` with an empty `except-interface=` (or `interface=`, `listen-address=`,
   `auth-server=`) counted as protection. Not documented; the worse case is assumed now. High finding for open DNS.
2. `src/exposure.rs:248`: `listen-address=,` counted as a limit. Open DNS was silent.
3. `src/exposure.rs:293`: the known false alarm, `DMQ-INTERFACE-UNKNOWN` with `local-service=host`. Gone if there is no
   `dhcp-range` and no `enable-tftp`; these are not limited by `local-service`.
4. `src/dns.rs:140`: a root anchor with a key tag that IANA has never published was silent next to a good one. Now
   `DMQ-VALUE-MALFORMED`, Medium.
5. `src/dns.rs:169`: an anchor for another domain hid that the root has none. Now `DMQ-ANCHOR-MISSING`.
6. `src/system.rs:13`, `src/options.rs:156`: empty `user=` and `group=` did not count as root.
7. `src/system.rs:85`: `//tmp/./a` did not count as below `/tmp`.
8. `src/dhcp.rs:13`: `dhcp-relay` with `*` counted as naming an interface.
9. `src/dhcp.rs:24`: `leasequery=0.0.0.0/1` and malformed values were silent.
10. `src/dhcp.rs:67`: `dhcp-option=252,"\n"`, an empty proxy setting, was reported as client routing.
11. `src/finding.rs:115,124`: two messages. README, specification, design, notices, changelog: the points above and more limits
    (no finding does not mean safe, distributions and OpenWrt, command line, digest, relays, public suffixes).

Tests were added for 1 to 10 in `tests/exposure.rs`, `tests/dns.rs`, `tests/services.rs` and `src/options.rs`, inside existing test
functions. The counts stay 22 and 38.

## Checked, no error found

- 193 option names equal to the manual of 2.93, no duplicates; first versions against five manual pages and the changelogs.
- Comments, blanks, commas, quotes, escapes and the cited changelog entries.
- `except-interface` against `listen-address`: manual and changelog do contradict each other.
- Root keys 38696, 20326 and 19036 against IANA; `dnssec-check-unsigned` since 2.80; cache of at least 150 with DNSSEC.
- No finding, `Debug` or `Display` carries input text. Memory figures. Licence files.

## Open

1. Not documented, needs the real program: empty values, quotes without an end, repeated single options, commas without a value.
2. `src/dhcp.rs:13`: relays on an outside address are not reported. Documented.
3. `src/dns.rs:140`: the digest of a root anchor is not compared. Documented.
4. `src/dns.rs`, `is_broad`: `co.uk` and the like are not recognised. Documented.
5. `stop-dns-rebind=no` counts as set; a Medium finding (`DMQ-VALUE-UNEXPECTED`) is there.
6. `local-service` alone is Info (`DMQ-DNS-LOCAL-SUBNETS`), although neighbours in the outside subnet get answers.
7. The exact version that brought `local-service=host` was not found.
8. Nothing was compiled or run.
