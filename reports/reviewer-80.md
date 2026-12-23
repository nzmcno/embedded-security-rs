# Report reviewer-80: embedded-sec-swupdate-config-audit

Date: 2026-12-23. Independent static review. Nothing was compiled, run or tested. No repository scripts and no state-changing git commands. Edited: the crate, one row of `specifications/swupdate-config-audit.md`, and this report.

**Method.** All files of the crate were read. The expected results of the integration tests were traced by hand, and most of those of the unit tests. Sources were downloaded to the scratch folder with the client name `crate-research/1.0`: the SWUpdate documentation of 2026.12.1, the release notes, the three advisories, the libconfig manual. The source code of SWUpdate and libconfig was not opened, nor was the example `swupdate.cfg`. The pages about handlers and suricatta and the advisories contain pieces of program text; only names, versions and behaviour were used.

## Compile errors

None found by reading. Checked on purpose: borrows between the reader, the settings and the report closure, the `settings!` macro, lengths of constant arrays (`HANDLERS` still has 44 rows), exhaustive matches after the new variants, functions newer than Rust 1.81.

## Fixed

| Place | Error | Fix |
|---|---|---|
| `src/config.rs`, `judge_certificates` | `forced-signer-name` before 2026.05.2 was Medium and named only GHSA-9r86-v62q-p96r. The same setting and versions have GHSA-68fx-rv4m-vh4r, a double free before the signature is checked | High, message and documents name both |
| `src/config.rs`, `judge_keys` | silent: `cert-purpose`, `forced-signer-name`, `crl-path`, `crl-check-all` with `Rsa` or `Gpg`, where they have no effect | new `SWU-SETTING-UNUSED`, Medium |
| `src/description.rs`, `judge_part` | silent: `hook` in `bootenv`, `vars`, `partitions` and lists with an unknown name. Release notes name hooks for boot loader variables and partitions | attributes are judged in every list |
| `src/part.rs`, table | `gptpart` counted as a change of partitions that needs no file. The documentation says it writes a file into a partition that exists | plain handler that needs a file |
| `src/description.rs`, `judge_part` | `uniqueuuid` only checks, but gave `SWU-PARTITIONS` | not counted |
| `src/values.rs`, `Settings::add` | `no-downgrading = "2.0"; no-downgrading = "";` kept `2.0`, although the last value is to be judged | the earlier value is removed |
| `src/reader.rs`, `include` | `@include }` swallowed the bracket, so the following settings were judged in the wrong group | the reader goes back by one token |
| `src/description.rs`, `open` and `link` | `images = { ref = "#./list"; list = ( ... ) }`: files in the inner list were not checked for a hash; only `SWU-LINK` appeared | the inner list is judged |
| `src/reader.rs`, `setting` | names in quotes (an error in libconfig) with long comments between their pieces were read again for each later name: quadratic work | such names are not compared |
| `src/path.rs`, `end_part` | silent: `/var/run/lock`, `/var/run/shm` | `/var/run` counts as `/run` |
| `src/address.rs`, `is_loopback_v4` | `127.0.0.256` counted as the device itself | numbers up to 255, no leading zero |
| `src/config.rs`, `has_weak_cipher` | `!MD5;RC4-SHA` was not weak; `;` separates entries, too | added |
| `src/setting.rs` | `digest-provider`, which an advisory shows in `globals`, gave `SWU-NAME-UNKNOWN` | added, only its form is checked |
| `README.md`, advice | an update to 2026.05.2 or newer stops all updates for GnuPG with CMS if the root certificate is not in `trustlist.txt` | step 3 says so |
| `README.md`, advice | recommended `forced-signer-name` without the version. In older versions, setting it opens GHSA-68fx-rv4m-vh4r | "only with 2026.05.2 or newer" |
| `README.md`, limitations | silent about `/tmp` as directory for temporary files, `postfailure` scripts before 2026.05.2, and the points under "Open" | added |

New or changed tests cover each change in the code. The quadratic work itself has no test; one checks that such names are not compared. One expectation of the author was wrong for this reason: `in_config(CONFIG, Rsa)` gave nothing.

## Checked without an error

- **Hashes:** every list, board, collection and mode, unknown handlers, `SHA256` in other letters, `sha256` inside of `properties`, twice, as a list or a number; the same in JSON and libconfig.
- **Advisories:** versions and conditions of GHSA-p837-xh6v-hmff.
- **First versions** of settings (2025.12 and 2026.12), as far as the release notes name them.
- **Limits:** 16 levels, 128 names, no recursion, indexes and arithmetic. No panic was found.
- **Secrets:** findings hold names of known settings and numbers, no text of the input.
- **Severities:** missing revocation check, older images, paths, signers, decryption key and a single copy agree with `embedded-sec-rauc-config-audit`. Plain HTTP with signatures is Medium here and Info there for streaming; the design notes explain it with tokens and withheld updates. There is no crate for Mender. `embedded-sec-uboot-env-audit` was only searched for its severities; it does not name `upgrade_available` or `bootlimit` in its README.
- **Provenance:** tables have an order of their own. No text or example from the documentation was seen in the crate. Licence files are equal to those of the repository.

## Open

1. The list of names in `swupdate.cfg` is incomplete, for example for `--hash-provider` and for the access token of ThingsBoard. The message of `SWU-NAME-UNKNOWN` is fair about it. A person who does not work on the code should compare the names with the example file.
2. `delta` has a `userid`, but `SWU-RUNS-AS-ROOT` does not judge it. The documentation does not say where the user of that process is set.
3. Boot loader variables in one board count for all boards, so `SWU-NO-SWITCH` can be missing.
4. `SWU-ONE-COPY` appears for a UBI volume with `replaces`, and for links that always lead to the other copy.
5. An `@include` where a value belongs gives `SWU-SYNTAX`, not `SWU-INCLUDE`.
6. What json-c does with comments, a last comma and repeated names is not known.
7. Stack sizes in the README are estimates and were only checked for plausibility.

## Tests, counted by `#[test]`, not run

34 unit, 59 integration, 4 property, 1 doc, 1 fuzz target.

Compile confidence: medium to high. This is an estimate from reading, not a compilation result.
