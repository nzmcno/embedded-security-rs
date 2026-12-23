# reviewer-58 — uboot-env-audit, one change in radius-observation

Date: 2026-12-23. Method: reading and tracing by hand. No cargo, rustc, rustfmt, tests, examples or repository scripts were
run; no state-changing git commands. Text edits were made with the edit tool and with inline Perl replacements that ran no
repository code. The compile statement is an **estimate**.

| Package | Scope | Compile errors | Logic errors fixed | Compiles (estimate) |
|---|---|---|---|---|
| embedded-sec-uboot-env-audit | all | 0 found | 12 | high |
| embedded-sec-radius-observation | one change | 0 found | 0 | not judged as a whole |

## U-Boot source

The source of U-Boot v2025.10 (GPL-2.0) was downloaded to the session scratchpad and read for facts only. `common/image.c` of
v2010.12 and v2012.10 was read for older behaviour of `verify`. Nothing was copied. The files are listed in the crate's
`THIRD_PARTY_NOTICES.md`.

Is `src/` modelled on it? My judgement: **no**. `shell.rs` returns words and separators and never expands or runs anything;
hush builds command trees. `variables.rs` iterates over borrowed slices; U-Boot fills a hash table. Names, control flow and
comments differ. What is the same follows from the format. This is a technical opinion, not legal advice.

## Fixed: something was missed without a finding

1. `src/shell.rs`, `ends_word` and `next`: `(` and `)` ended a command. In `setenv bootargs mtdparts=x:1M(boot),-
   init=/bin/sh` everything behind `(` was lost, and `boot` was taken for a command.
2. `src/shell.rs`, `escape`: a backslash before a line end joined `echo a` and `dhcp` into one word. `printenv` prints a line
   end inside a value exactly like this.
3. `src/variables.rs`, `next_in_block`: ` verify=n` was not the variable `verify`. U-Boot skips blanks before a name.
4. `src/audit.rs`, `setting`: `verify=on` or `verify=abc` was "unclear" (Medium). U-Boot takes every value that does not begin
   with 1, y or t as "no". Now UEA-033, High. An empty value or a reference stays unclear.
5. `src/names.rs`, `root`: `failbootcmd`, `localcmd`, `fastboot_bootcmd` and `fdt_fixup` are run by U-Boot and were not
   followed.
6. `src/args.rs`, `parameter`: `roothash=${x}` counted as an integrity check even if `x` was empty or unknown, and so
   suppressed UEA-066 and UEA-067.
7. `src/kernel.rs`: `systemd.verity=0` and `rd.systemd.verity=0` switch off what `roothash=` sets up. Now UEA-069, High.
8. `src/audit.rs`, `audit_image`: one erased or damaged copy, redundancy not stated: nothing was audited, but
   `is_incomplete()` could be false. Now UEA-017.
9. Values with backslashes were judged as written, although U-Boot removes one level when loading. New finding UEA-078
   (Low, "not judged").

## Fixed: other

10. `src/variables.rs`, `next_in_text`: the last line of a Base64 value was shown as a name if a blank followed it.
11. `src/shell.rs`, `reference`: a row of unclosed `${` cost quadratic time. The search now ends after 256 bytes, and such a
    reference counts as unknown.
12. `src/args.rs`, `referenced_arguments`: values set by scripts were read again after the limit of lookups was reached.

README, specification and design notes: the crate does not count "everything that one of the shells might run"; signature
checks and `verify`; answers to the author's open questions; order of steps before a setting is changed; parts of multi-line
values that can be shown as names.

Tests added: 12. Changed: the lists in `image_checks` and `other_roots`, and one lexer expectation that asserted error 2.

## Compared with reviewer-54

Both agree: `verify` switched off skips the check of configuration signatures, even if a key is required, and a separate image
in `bootm` goes around the configuration. `with_signature_required` and the README now say so. UEA-033 stays High in any case.

## Checked without a finding

- CRC range with and without the flag byte; 255 and 0; active and obsolete flags of NOR flash; size search (linear).
- `run a; run b`, `distro_bootcmd` with `boot_targets`, A/B with `altbootcmd`, nested `setenv`, `if`, `for`, abbreviations.
- Findings hold only numbers and names from tables. `Debug` and `Display` show no value apart from the documented exceptions.
- Every limit gives a finding. Codes, "U" marks and the specification table agree (compared by text search).
- License files are identical to those in the root.

## Part 2: EAP in Accounting-Request

The change is correct. RFC 3579 section 3.3 does not allow either attribute there, and RFC 2869 section 5.19 agrees. The packet
keeps `RADIUS-MISPLACED`; transport, length, method, key and identity findings do not depend on the condition. Over TLS its
highest severity falls from High to Medium. The test was traced by hand. The result is in that crate's `docs/validation.md`.

## Open

- What only the simple shell would run (a `;` inside double quotes, commands behind `#`) can be missed. Documented.
- UEA-078 reports backslashes; the crate does not judge the value as U-Boot loads it.
- `bootdelay` that is not a number is Medium. U-Boot probably reads it as 0, which is High without keyed autoboot.
- `save` (writes a file) is not in the command table and is taken as an abbreviation of `saveenv`. Listing it would hide the
  abbreviation in builds without that command.
- A value that a script sets after the variable was run is not followed. Documented.
- In text, a line of a multi-line value that contains `=` can be shown up to the `=` as a name. Documented.
- `extension_overlay_cmd`, `sysrstcmd` and variables run by board code are not followed.
- The newer hush parser of U-Boot was only searched for parentheses: it has subshells. `(dhcp)` gives an unknown command.
- Versions other than v2025.10 were not compared, apart from `verify`. What `fw_printenv name` shows for duplicates is open.
- Stack and RAM figures are the author's estimates. `reports/agent-53.md`, the task file and the registry still say 77 codes or
  were not checked; they were not changed.
