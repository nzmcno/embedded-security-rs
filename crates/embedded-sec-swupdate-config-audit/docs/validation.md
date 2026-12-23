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
cd fuzz && cargo +nightly fuzz run audit_text -- -max_total_time=300
```

## Comparison with SWUpdate

On a test machine, never on a device in use. `swupdate -c -i <image>` checks an image without installing it. Use builds with and without `CONFIG_SIGNED_IMAGES`.

1. For each description in `tests/` with `SYNTAX`, `NAME-REPEATED` or `BYTE-ORDER-MARK`, SWUpdate must refuse the image. For the quiet text it must not.
2. Remove one `sha256` in each list (`images`, `files`, `scripts`) of a signed image. SWUpdate must refuse it each time. Find out what it does with `partitions` and with a list of an unknown name.
3. Repeat step 2 for a `sha256` in upper case and for one with 63 digits.
4. Compare the names in the example configuration of the version in use with `src/setting.rs`. Its header has to say CC0-1.0; the source itself stays closed for whoever works on this package.
5. Set `userid` and `groupid` in `globals`, in `delta`, in `download` and in quotes, and look at the users of the processes with `ps`. Do the same with `user` and a name that the device does not have.
6. Use a name with a dot, a comment in JSON, a last comma in JSON, and an array with mixed types.
7. Start the web server with only `global-auth-file`, with only `auth-domain`, and with a file that does not exist, in 2026.05.2 and 2026.12.1. Set both certificates without the option for TLS, and see whether it speaks plain HTTP.
8. Look at the rights of both sockets: without a mode, with `"0660"`, with `660` as a number, with `"0669"`, and with a group that does not exist. Then try `swupdate-client` and an update from the server with a process that has a user of its own.
9. Set `strictssl` and `nocheckcert` for hawkBit and for a server written in Lua, against a server with a wrong certificate.
10. Name two different keys in `ca-path` and `public-key-file`, and install an image for each.
11. Give `no-downgrading` the values of the unit test in `src/values.rs`, and install an image with a lower version.
12. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

Counted by `#[test]`, not run: 39 unit tests, 83 integration tests, 4 property tests, 1 doc test, 1 fuzz target.

- `src/text.rs`: strings, escapes, comments, comparisons, variables, encodings, misleading characters and their neighbours, secrets.
- `src/lexer.rs`, `src/reader.rs`: tokens, events, syntax errors, repeated names, names and nesting at and above the limits, includes, numbers.
- `src/setting.rs`, `src/setup.rs`, `src/values.rs`: places and names, names that do nothing in their place, forms and first versions by place, versions, comparison of releases, numbers in texts, counts.
- `src/path.rs`, `src/address.rs`, `src/part.rs`, `src/config.rs`: places, schemes and hosts, handlers, patterns, ciphers.
- `src/finding.rs`: messages, full list.
- `tests/format.rs`: encodings, both formats, names, sections, links, includes, variables, limits, forms of values, versions.
- `tests/signatures.rs`: keys for each kind of signature, `ca-path` alone and with `public-key-file`, providers, also one that contradicts the caller, settings without effect, an unknown purpose, GnuPG, signers, revocation, older images, update types, decryption keys, places.
- `tests/services.rs`: addresses, certificates that are not checked, stated servers, tokens, headers, ciphers, groups that overlap, names without effect, long texts, web server with its password and TLS, programs, restarts, logs, boot loader.
- `tests/rights.rs`: users by number and by name, users in the wrong place, groups for programs, modes and groups of the sockets, unclear values without a version, limit of connections.
- `tests/parts.rs`: hashes, handlers, files, scripts, hooks, encryption, versions of parts.
- `tests/fallback.rs`: hardware, version, copies, targets, switching, boot loader variables, markers.
- `tests/typical.rs`: the typical texts of the README and the texts of the example.
- `tests/redaction.rs`: output for intact, truncated and damaged texts and for values under other names, searched for every run of eight characters of the values.
- `tests/properties.rs`: no panic on arbitrary bytes and pieces, lines in range, consistent counts, output independent of names, a missing hash is never overlooked.
- `fuzz/fuzz_targets/audit_text.rs`: line numbers in range and consistent counts, for four setups and both kinds of texts.

Every finding code occurs in the expected results. All of them were worked out by hand.

## Static review

Self-review by the author, agent-79, 2026-12-23: see `reports/agent-79.md` in the repository.

## Changes after the independent review

agent-89, 2026-12-23, see `reports/agent-89.md` in the repository. Written after the review by reviewer-80; reviewer-87 reviewed it, see the last section. It concerns nearly all of `src/config.rs` and `src/setting.rs`, most of `src/values.rs`, `src/finding.rs` and `src/setup.rs`, a few lines of `src/description.rs`, and the tests for `swupdate.cfg`. The facts come from `reports/agent-86.md`; nobody has checked them on a running SWUpdate. The author traced the expected results by hand and compared the codes, the table in the README and the tests with a text search.

Open:

- Which values `server` in `suricatta` accepts, and which modules exist, is known only in part. The crate does not evaluate it.
- Whether `max_download_speed` for wfx is a number or a text. Both are accepted.
- Limits for the length of texts in `globals` are "commonly" 255 according to the report. Single settings may differ.
- Names of providers other than those in the example configuration. An unknown one does not decide which key is needed.
- Releases before 2022.12, and the point releases that the report did not open.

## Static review (independent)

This review concerns the state before the changes above.

reviewer-80, 2026-12-23. Reading only; nothing was compiled or run. Details with file and line: `reports/reviewer-80.md` in the repository.

**Checked:** all source files as a compiler would read them; the reader against the libconfig manual and JSON; settings, handlers, versions and advisories against the documentation of 2026.12.1, the release notes and the three advisories; the expected results of the integration tests, traced by hand, and most of those of the unit tests; the advice in the README; the severities against `embedded-sec-rauc-config-audit`; sources and licences.

**Fixed, each code change with a test except where noted:**

1. `forced-signer-name` before 2026.05.2 was Medium, without a word about GHSA-68fx-rv4m-vh4r, which needs no valid signature. Now High.
2. Settings for certificates had no finding with `Rsa` or `Gpg`, where they have no effect: `SWU-SETTING-UNUSED`.
3. Hooks in `bootenv`, `vars`, `partitions` and lists with an unknown name were silent.
4. `gptpart` was taken for a handler that changes partitions and needs no file. `uniqueuuid` only checks, but was counted as a change.
5. An empty or too new value did not replace an earlier one with the same name.
6. `@include` in front of a bracket swallowed the bracket and shifted the groups.
7. Files in a list next to a `ref` were not checked for a hash.
8. Names in quotes with long comments between their pieces made the work grow with the square of the length. No test measures this; one checks that such names are not compared.
9. Smaller ones: `/var/run/lock`, numbers above 255 in a loopback address, `;` between ciphers, the name `digest-provider`.
10. README: the repaired versions need `trustlist.txt` for GnuPG with CMS; `forced-signer-name` should not be set on older versions; more limitations.

**Open** (two more points, about missing names and the user for `delta`, were closed by agent-89):

- Boot loader variables in one board hide `SWU-NO-SWITCH` for another board.
- `SWU-ONE-COPY` appears for a UBI volume with `replaces` and for links that always lead to the other copy.
- An `@include` where a value belongs gives `SWU-SYNTAX`, not `SWU-INCLUDE`.
- What json-c does with comments, a last comma and repeated names is not known.

## Static review (independent), of the changes by agent-89

reviewer-87, 2026-12-23. Reading only; nothing was compiled or run. Details: `reports/reviewer-87.md` in the repository. The source of SWUpdate and libconfig was not opened.

**Checked:** the 154 rows of `src/setting.rs` against `reports/agent-86.md`; the changed source files as a compiler would read them; the expected results of `tests/rights.rs`, `tests/services.rs`, `tests/signatures.rs`, `tests/typical.rs` and `tests/format.rs`, as far as they concern `swupdate.cfg`, traced by hand; all 106 codes in README and tests by a text search; the advice in the README against the example configuration (CC0-1.0) and the documentation.

**Fixed:**

1. No finding for a socket with a group and a process with a user, but without a group: it cannot get in, and updates can stop. The same for a socket whose group is written as `root` or `0`. Now `SWU-SOCKET-GROUP`.
2. Without a stated version, a socket mode that is a variable of the build system or not octal hid `SWU-CONTROL-SOCKET-OPEN`, and a variable as `user` hid `SWU-RUNS-AS-ROOT`. Older versions ignore these settings.
3. `forced-signer-name`, `crl-path` and others counted as protections if the caller stated `Cms`, or `Required` without a version, and `digest-provider` named a library for RSA or GnuPG. Now `SWU-SETTING-UNUSED`.
4. An unknown `cert-purpose` stops the start for every kind of signature, but was reported only for certificates.
5. The advice about `usetokentodwl = false` did not say that hawkBit itself needs the token: devices would get no images. README and message say so now.
6. Rows about `update-type-required`, `decryption-key-file`, `allowed-origin` and `timeout` were missing in the table "Before you change a configuration".

**Open:**

- `nocheckcert` in `download`: the report gives 2024.05 for names of connections there and 2024.12 for this name in the file. The table has the earlier one, which reports more.
- With a stated `UpdateServer::Hawkbit`, a number as `id` or a text as `polldelay` in `suricatta` is accepted, although hawkBit ignores it.
- `userid` above 2147483647 counts as a user. Whether SWUpdate reads such a number is not known.
- An entry of `processes` without `exec` does not start, but gives `SWU-PROCESS-AS-ROOT`. So does a program with the name of a known group, such as `download`.
- `usetokentodwl` in `suricatta` is not looked at for a token in `hawkbit`, so `SWU-TOKEN-WITH-DOWNLOAD` can be a false alarm.
- Whether a process keeps further groups of SWUpdate, with which it could reach a socket, is not known.
