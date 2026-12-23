# reviewer-82 — time-sync-config-audit

Date: 2026-12-23. Method: reading and tracing by hand. No cargo, rustc, rustfmt, tests, examples or scripts of the repository
were run; no state-changing git commands. The compile statement is an **estimate**.

| Package | Scope | Compile errors | Behaviour errors fixed | Compiles (estimate) |
|---|---|---|---|---|
| embedded-sec-time-sync-config-audit | all, and `specifications/time-sync-config-audit.md` | 0 found | 20 | high |

Tests now: 26 unit, 46 integration (4 of them property), 1 doc, 1 fuzz target (before: 26, 45, 1, 1).

## Licence

**DONE**, as a technical reading, not as legal advice. Only documentation was read, no source file of any of the five programs.
All seven tables are in alphabetical order. A comparison of all source, test and text files of the package with the manual pages
that I read found no equal run of seven words, except digits. ntp.keys(5) of the Debian packages was added to the notices.

## Fixed: a danger without a finding

1. `src/chrony.rs:571`, `src/sources.rs:13`: any `maxchange`, also one of years, made steps at any time Low. It now counts only up
   to one day and if it begins within 100 updates. Both bounds are a decision of this review, named in README and design.
2. `src/ntp.rs:567`: `tinker panic` with a huge value had no finding. Above one day it is judged like 0.
3. `src/chrony.rs:445`: `initstepslew` sets the clock from servers without authentication. New finding `TSC-START-OPEN`, Medium.
   Without a server it does nothing, but it hid `TSC-NO-STEP`.
4. `src/ntp.rs:854`: blocked sources were seen only if both default restrictions had `ignore` or `noserve`. Now also
   `restrict source` with these flags, `notrust` with sources without a key, `ignore ntpport` (answers come from port 123), and
   one closed address family (Low).
5. `src/ntp.rs:708`: `restrict source` without `noquery` lets the servers query the device. Now `TSC-QUERY-NETWORK`.
6. `src/chrony.rs:538`: `certset` was ignored. A source with an empty set never works; now `TSC-CERT-NO-ROOTS`. A list for set 1
   hid the empty set 0.
7. `src/chrony.rs:322`: `refclock` with `pps`, `local` or `:extpps` counted as a source that tells the time.
8. `src/chrony.rs:322`, `src/ntp.rs:483`: unknown words and missing values in lines of attached clocks were silent.
9. `src/chrony.rs:275`: `maxsources` for `server` counted as several sources.
10. `src/keys.rs:59`: AES keys of chrony with the wrong length were accepted.
11. `src/keys.rs:28`: names of key types from another program were accepted (`AES` for ntpd, `AES-128` for chrony).

## Fixed: a wrong finding

12. `src/tables.rs:112,175,198,211,217`: `log`, `automax`, `logconfig`, `pollskewlist`, `revoke` without a value.
13. `src/tables.rs:210`: `pidfile` was called foreign for NTPsec.
14. `src/ntp.rs:186`: `logconfig=syncstatus`, a spelling of the manual, was unknown.
15. `src/chrony.rs:495`: `require trust` in the line of a source has the effect of `mix`; it was ignored.
16. `src/chrony.rs:538`: `ntstrustedcerts` for a set that no source uses was reported as an addition to those of the system.
17. `src/chrony.rs:538`: `nocerttimecheck` was Medium although all sources use a limited set.
18. `src/ntp.rs:483`: an attached clock with `noselect` counted as a source or as the own clock.
19. `src/ntp.rs:483`: `mode` and `unit` were also found where they are the value of another option.
20. `src/timesyncd.rs:38`: the unit μs of systemd.time(7) was refused.

## Fixed: tests and texts

- Changed expectations, because they held the errors above: `tests/chrony.rs` `steps`, `certificates`; `tests/ntp.rs`
  `restrictions` (one family, `ntpport`); `tests/others.rs` `key_files`; `src/keys.rs` `types`; `tests/typical.rs` message.
  New: `restrictions_that_block_the_sources` and cases for every point except 17 and 19.
- README, "Before you change a device": no sentence was found that leaves a device with a wrong clock for good. Three were
  incomplete: starting without a battery (`chronyd -s`, own certificate), a negative third number of `maxchange`, and which flags
  must not be in `restrict source`. `notrust` was not mentioned.
- Specification: `ntsaeads` is on the page of 4.6.1. Point 8 of "Could not be confirmed" is settled with ntp.keys(5) from Debian.
  Point 9 is new.

## Checked, no error found

- All names and first versions of the tables against each manual page from 3.5 to 4.9, ntp.org 4.2.8, NTPsec and timesyncd.
- `allow` and `deny`, `minsources`, defaults, `trustedkey`, driver 28, continuation and comments of timesyncd, BusyBox options.
- Severities against the README, `dnsmasq-config-audit` and `ntp-observation`; the comparison is in `docs/design.md`.
- Rust 1.81, `no_std`, no `unsafe`, no indexing by input, output without text of the input, expected results of all tests.

## Open

1. "Could not be confirmed" 1 to 7: the documents that were read do not settle them. Number 5 has no influence on a result.
2. NTPsec may let its own servers through a closed default restriction. `TSC-SOURCES-BLOCKED` can be too strict there.
3. `src/chrony.rs`: certificate sets other than 0 are not told apart. Documented.
4. `src/chrony.rs`: several corrections below `maxchange` can still move the clock far. Documented; the finding stays Low.
5. `src/ntp.rs`: `kod` without `limited`, and a large part of all addresses with `ignore`, have no finding of their own.
6. `src/tables.rs`: `sysinfo`, `sysstats` and `saveconfig` occur on one page of ntp.org only and are reported as unknown.
7. `src/text.rs`: numbers with an exponent are reported as malformed. Documented.
8. BusyBox was compared with one manual page of one distribution.
9. `rustfmt` was not run.
