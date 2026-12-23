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
cargo run --example audit_config
cd fuzz && cargo +nightly fuzz run audit_text -- -max_total_time=300
```

## Comparison with Mender

On a test machine that is not connected to a server in use, with 3.5.3, 4.0.7, 5.0.6 and 5.2.1 of the client and 2.3.4 and 3.1.1 of `mender-connect`. `--config` and `--data` select the files.

1. For each text in `tests/` with `MENDER-SYNTAX`, `MENDER-VALUE-TYPE` or a conflict, compare what the program does with the README: refuse the file, or go on without the file, the setting or the rest.
2. Give each setting in `src/key.rs` a value of a wrong type. A program written in Go must refuse it in the versions that know the setting, and accept it in the others.
3. Repeat settings and sections in one file, also in another letter case and with `U+017F` and `U+212A`, and look at which value counts.
4. Put a list or a section into the fallback file only, into the main file only, and into both.
5. Try the addresses in `src/address.rs` against a test server.
6. Install a test artifact without a signature, with one, and with a wrong one: without a key, with `ArtifactVerifyKey`, with `ArtifactVerifyKeys`, and with an empty path.
7. For `mender-connect`, compare sessions with no limit, one limit and both, and file transfer with each setting in `Limits`, before and after 3.0.0.
8. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/text.rs`: escapes, comparisons, misleading characters and their neighbours, URLs with a password, form of a token.
- `src/json.rs`: valid and damaged texts, depth, numbers, lists that are read again.
- `src/context.rs`: order of versions, dialects, ranges of settings.
- `src/key.rs`: table and enum, names, forms of values.
- `src/document.rs`, `src/settings.rs`: repeated names and sections, wrong types, lists, skipped content, merge, conflicts.
- `src/address.rs`, `src/path.rs`: kinds of addresses and directories.
- `src/finding.rs`, `src/lib.rs`: messages, several places, full list, `Debug` of a text.
- `tests/syntax.rs`: encodings, JSON, limits, names, types, versions, secrets, files that are not known.
- `tests/servers.rs`: addresses, lists, certificates, tokens, servers of `mender-connect` 1.x.
- `tests/keys.rs`: missing, empty and conflicting keys, paths, versions.
- `tests/merge.rs`: main file and fallback file together.
- `tests/client.rs`: certificate of the device, paths, partitions, intervals, a missing interval for retries in several versions, timeouts, fixed values.
- `tests/connect.rs`: terminal, sessions before and after 3.0.0, file transfer, port forwarding, versions.
- `tests/typical.rs`: the typical configurations and the example of the README.
- `tests/redaction.rs`: output for intact, truncated and damaged texts and for values under other names, searched for every run of eight characters of the values.
- `tests/properties.rs`: no panic on arbitrary bytes and values, consistent counts, output independent of names, `SkipVerify` is never overlooked.
- `fuzz/fuzz_targets/audit_text.rs`: line numbers in range, consistent counts for five versions and both kinds of files.

Every finding code occurs in the expected results. By text search: 38 unit tests, 73 integration tests (4 of them property tests), 1 documentation test, 1 fuzz target.

## Static review (independent)

Date: 2026-12-23, reviewer-92. Method: reading and tracing by hand. **Nothing was compiled or run.** Sources read, in parts: the parser, the configuration, the servers and the polling of `mender` 2.6.1, 3.5.3, 4.0.0, 4.0.7, 5.0.0, 5.0.6, 5.1.0 and 5.2.1; configuration, sessions and limits of `mender-connect` 1.0.0, 1.2.1, 2.3.4, 3.0.1 and 3.1.1; change logs, documentation, and the vendor's text about CVE-2025-67903.

No compile error was found. Fixed:

- **No finding:** `pkcs11:` as `ArtifactVerifyKey`, in `ArtifactVerifyKeys`, or as `ServerCertificate`. These settings take only files.
- **Too mild:** a key for signatures without an absolute path, or its text instead of a path, was Medium. It is High now.
- **No finding:** `Sessions.StopExpired` on, but no limit, with `mender-connect` before 3.0.0 or without a version. The sessions never end.
- **No finding:** a wrong `DeviceTier` in the fallback file if the main file has a valid one. The client refuses it all the same.
- **Known gap closed:** a missing `RetryPollIntervalSeconds` is Low for the versions that then retry without a pause. The README named 4.0.x as affected, which is wrong: it is 5.0.0 to 5.0.4 and 5.1.0.
- **Too severe:** 0 for `RetryPollIntervalSeconds` was Medium. Retries stop after a few times, so it is Low.
- Two messages say what to set. The README names `MenderClient.Disable` as not judged, and that 4.x is only assumed to be affected by the CVE.

Open:

- `Chroot` in a directory that holds the fallback file, such as `/var/lib/mender` or a directory above it, has no finding of its own.
- After a conflict or a refused `DeviceTier` in the main file, C++ uses later settings of the fallback file, while this crate judges those of the main file. The conflict itself is High.
- `null` inside a list of texts is an empty text for Go, and a wrong type (High) for this crate.
- Whether Go keeps parts of the entries of `Servers` in the fallback file if the main file has the list with incomplete entries was not checked.
- Nothing was compared with the running programs. The steps are above.

Estimate, not a compilation result: about 88 % that all targets compile without a change.
