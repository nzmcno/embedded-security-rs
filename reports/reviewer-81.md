# reviewer-81 — bluez-config-audit

Date: 2026-12-23. Method: reading and tracing by hand. No cargo, rustc, rustfmt, tests, examples or scripts of the repository
were run; no state-changing git commands. The compile statement is an **estimate**.

| Package | Scope | Compile errors | Logic errors fixed | Compiles (estimate) |
|---|---|---|---|---|
| embedded-sec-bluez-config-audit | all, and `specifications/bluez-config-audit.md` | 0 found | 6 | high |

Tests now: 19 unit, 38 integration, 3 property, 1 doc, 1 fuzz target (before: 17, 35, 3, 1, 1).

## Licence

**DONE**, as a technical reading, not as legal advice. BlueZ is GPL-2.0-or-later and LGPL-2.1-or-later. I read both sides.

- `src/value.rs`, `src/judge.rs`, `src/settings.rs`, `src/text.rs`: own structure, order and wording. No function follows the
  steps of a function in the source. No message or comment was taken over.
- `src/key.rs`, `SECTIONS`: **too close, rewritten.** The lists of names followed the order of the key tables in `src/main.c`.
  In `[GATT]` that order differs from the published `main.conf`, so it did not come from there. Sections and names are now
  alphabetical, and a unit test holds the order of the names.
- A search for equal runs of five words between the crate and the BlueZ, GLib and Linux files read found names of licences,
  names of files in the notices, and one UUID, which is an identifier.

Why DONE and not PENDING: the open question was the comparison, and it was made with the files that the author read. I made
the change in `src/key.rs` myself, so nobody else has looked at that part. It is a sorted list of names.

## Fixed

1. `src/judge.rs`, `pairing`; `src/key.rs`, `is_known_in`: **an open device had no finding.** Up to 5.50, BlueZ allows pairing at
   each start and, without an agent, reports no input and no output. Linux then accepts others without a question (`smp.c` and
   `hci_event.c` read for LE and Classic). Now `BLUEZ-PAIRABLE-WITHOUT-AGENT`, High, also without a stated version.
   `AlwaysPairable` was taken as effective from 5.22 to 5.46, where BlueZ has the name but never reads it. It counts since 5.51.
2. `src/value.rs`, `timeout`: 5.69 refuses every timeout. `PairableTimeout=60` was taken as effective; there is no limit.
   Without a version there is now an Info finding.
3. `src/value.rs`, `key_size`: 5.67 and 5.68 refuse 7 to 15. `KeySize=15` was taken as effective.
4. `src/value.rs`, `experimental`: from 5.62 to 5.64, `Experimental=0` switches the interfaces on. It was reported as refused
   and off.
5. `src/judge.rs`, `gatt`; `src/settings.rs`: `Encryption` in `[CSIS]` is off by default from 5.67 to 5.70, although documented
   as on. Now `BLUEZ-SET-KEY-READABLE`, Low, if `SIRK` is set. Only the presence of `SIRK` is stored, not its value.
6. `src/text.rs`, `first_broken_line`: `Encoding=x` in the first section makes GLib refuse the whole file. The crate judged the
   other lines as effective.
7. README, specification, `docs/design.md`, `src/finding.rs`: the statements about these points. "In 5.22 pairing began to
   depend on a registered agent" was wrong, it is 5.51. "Write the line out, and there is no doubt" holds from 5.54.

Tests were added for 1 to 6, mostly in `tests/versions.rs`. Changed expectations: `power_at_start` (now `changed_defaults`),
`keys_and_their_first_release`, `a_good_file_without_a_release`, and `first_releases` in `src/key.rs`.

## Checked, no error found

- First releases and defaults of the other judged keys; values of `Privacy` before and since 5.63; numbers before and since 5.67.
- The names without a judgement, against 5.88. `ScanIntervalAdvMonitoring` is in a table of BlueZ up to 5.85 but has no effect,
  so "unknown" is right. A test was added.
- Rules for lines against GLib 2.56.4, 2.74.6, 2.84.0 and 2.86.0, and against the rauc package.
- Severities, among themselves and against the hostapd package.
- Rust 1.81, `no_std`, no `unsafe`, no indexing or arithmetic that can panic, capacity 0, output without text of the input.
- Expected results of all tests, the README example and the table of typical files, by hand.
- README advice: nothing found that opens a device or locks the owner out, after the changes above.

## Open

1. `src/value.rs`: escapes are not resolved. Since 5.67 `DiscoverableTimeout=\s0` means no limit; reported as refused, also
   Medium. Documented.
2. `src/value.rs`, `key_size`: 5.67 and 5.68 accept sizes above 16, and then no key is long enough. Reported as refused.
   Documented.
3. `src/text.rs`: unusual characters in a language bracket, and a NUL byte before `]`, can make GLib refuse the file. The crate
   does not see that. Documented.
4. `src/judge.rs`, `pairing`: up to 5.50 the High finding stays although `PairableTimeout` limits the time. Whether it should be
   weaker then is a decision for the owner of the package.
5. `src/judge.rs`, `start`: in 5.65 to 5.76, Bluetooth stays off if `main.conf` is missing or refused. The crate reports an Info
   too much. Documented.
6. Packages of distributions may know `ClassicBondedOnly` before 5.54. The crate then says that the release does not use it.
   Documented.
7. The Ubuntu page about CVE-2023-45866 gave no usable text, so the range 5.37 to 5.70 was not checked again. Debian was.
8. Behaviour without an agent was read in the source of BlueZ and Linux 4.14 (`hci_event.c` also 6.6), not tried on a device.
   `docs/validation.md` has the steps.
