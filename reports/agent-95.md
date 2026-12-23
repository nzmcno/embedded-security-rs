# Report agent-95 — miniupnpd-config-audit

Date: 2026-12-23. Authoring only. **Nothing was compiled, run or tested.** No state-changing git commands. Files were
written with the write and edit tools; the two license files were copied with `cp`. Downloads went to the session scratchpad.

## Decision

CREATE `crates/embedded-sec-miniupnpd-config-audit`. No package of the repository reads `miniupnpd.conf`, and no crate was
found that judges it. Searches and crates: `specifications/miniupnpd-config-audit.md`.

## Result

`audit(text, &setup)` returns findings with 59 codes (`UPD-`), severity, setting, line and a second line. `Setup` takes the
version, the firewall and the home networks. What is not stated counts as the worst case.

Facts that decided the design, from the source of 23 releases (1.8 to 2.3.14):

- A request that fits no rule is accepted. The first rule that fits decides.
- `secure_mode` is off by default up to 2.3.3 and looks for `yes`; since 2.3.4 it is on and looks for `no`.
- An unknown name or a wrong rule stops the service since 2.2.3. Before, the line was left out.
- Rules do not hold for IPv6.

Rules are compared as sets, so halves (`/1`), ports from 1, masks with holes and several rules together are recognized. The
limits are 64 rules and 1 000 000 comparisons; reaching them is a finding.

## Checks made with tools (text only)

- The 52 names in `src/names.rs` equal the table of 2.3.14; the numbers of new names per version agree with the tags.
- The 59 codes in `src/finding.rs` equal those in the README. Each is used in the source and occurs in a test.
- The values of the redaction test share no run of eight characters with messages or names that can appear.
- License files equal the root files. Brackets are balanced in all Rust files.

## Static self-review

Expected results were traced by hand. Fixes made on the way:

1. The limit of 200 000 comparisons was too low: 64 rules for single devices take about that many. Now 1 000 000.
2. Values of the redaction test contained words of the crate's messages (`administ…`, `everythi…`).
3. A method that only tests use was left in the normal build.
4. The README named `-S0` for all versions; before 2.3.4, `-S` has the opposite meaning.

## Unresolved issues / assumptions

- Least certain for the compiler: closures passed as `&mut dyn FnMut` in `src/access.rs`, and type inference in the test tables
  and strategies. Formatting was not checked.
- Severities are a judgement. No end of the rules is Medium if programs can open ports only for their own device.
- Before 2.3.10, the program accepted some rules that the crate calls unreadable. This gives a finding, but the rule is not
  judged.
- Whether a build knows a setting is not in the text. One note says so.
- Work limit on a small processor: the time for 1 000 000 comparisons is not measured.

## Not checked

- A running miniupnpd. Versions before 1.8.
- Files for the firewalls (`netfilter/`, `pf/` and others) were not opened because of possible other licenses.
- The documentation of OpenWrt: the page asked for a check for robots, which was not bypassed. Its start script is GPL-2.0 and
  was not opened. No statement is made about defaults of a distribution.
- Crates were judged by their descriptions only.
- No independent review yet.
