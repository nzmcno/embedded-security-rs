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

## Comparison with OpenVPN

On a test machine of your own without a network, with 2.4.12, 2.5.11, 2.6.24 and 2.7.10:

1. For each line that the tests expect as `LINE-BROKEN`, `OPTION-UNKNOWN`, `OPTION-VERSION` or `OPTION-REFUSED`, OpenVPN must stop with an options error, or warn after `setenv opt`.
2. For each row of `src/option.rs`, compare the number of parameters: one too few and one too many must be refused.
3. With `verb 4`, OpenVPN prints the options in effect. Compare cipher, TLS version and compression with the table of defaults in the specification.
4. Connect a client without a check of the server to a server with a client certificate of the same CA that has no extended key usage. It must succeed, also with `ns-cert-type server`; with `remote-cert-tls server` it must fail. Repeat with a certificate limited to clients: OpenSSL must refuse it without any option. Repeat with an empty `<peer-fingerprint>`: it must succeed.
5. Measure type sizes and stack use on `xtensa-esp32s3-none-elf`, and update the README.

## Authored tests

- `src/text.rs`: words, quotation marks, backslashes, 16 words, blocks, connections, dashes, length, misleading characters, numbers.
- `src/option.rs`: names unique, ranges in order, options of connections.
- `src/value.rs`: ciphers, digests, TLS versions and lists, versions, addresses, paths, headers of keys.
- `src/finding.rs`: codes unique, messages, full list.
- `tests/syntax.rs`: spellings, refused lines, parts not evaluated, connections, roles, replaced lines.
- `tests/client.rs`: checks of the server, fingerprints, wrong side, point to point, logins, proxies, IPv6.
- `tests/server.rs`: certificates, revoked certificates, passwords, tokens, missing parts, control keys, pushed options.
- `tests/channel.rs`: ciphers, digests, defaults of each version, compression, TLS, static key.
- `tests/device.rs`: management, programs, privileges, the typical configurations of the README.
- `tests/redaction.rs`: keys and passwords in blocks, comments, proxy headers and variables; output for a text cut at every place, searched for its secrets.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, output independent of names, `cipher none` is always High.
- `fuzz/fuzz_targets/audit_text.rs`: line numbers in range, consistent counts for three versions.

Every finding code occurs in the expected results.

22 unit tests, 33 integration tests, 4 property tests, 1 doc test, 1 fuzz target. Not executed.

## Static review (independent)

Reviewer: reviewer-74. Date: 2026-12-23. By reading and by tracing expected results by hand. Nothing was compiled or executed; validation stays **NOT_RUN**.

**Checked:** all source, test, example and fuzz files for compile errors under Rust 1.81; the splitting of lines and blocks next to the source of all four OpenVPN versions; role, defaults and the checks of the server, for certificates also OpenSSL 3.0.15; all 324 rows of the option table by a text comparison with the four sources (names, numbers of parameters, versions, place in `<connection>`, accepted by push), and by reading the meaning of those with rules for identity, keys, ciphers, compression and programs; options that can hold secrets; the advice in the README; the expected results of all tables in `tests/` and of the unit tests; equal runs of words with the OpenVPN files.

**Fixed:**

- `ns-cert-type server` counted as proof of the server. It also accepts a client certificate without a stated usage, so a client with only this line had just a Low finding. Now also `SERVER-CHECK-UNCLEAR`.
- A `peer-fingerprint` list without any fingerprint, or one that OpenVPN skips after `setenv opt`, silenced `SERVER-NOT-VERIFIED`.
- `setenv opt crl-verify FILE file` is skipped by OpenVPN and counted as active.
- `cipher none \` was not judged as `none`, since the crate refused a backslash that OpenVPN ignores.
- `push "verb 7"` was a refused push. Clients accept it and log their keys.
- `compat-mode 2.3.6-x` was refused, but old defaults are in use. `compat-mode 0.0.0` switches nothing on.
- `tls-ciphersuites TLS_SHA256_SHA256` (no encryption) and `COMPLEMENTOFDEFAULT` were not weak.
- Passwords in `http-proxy-option` headers and in `setenv API_TOKEN ...` had no finding.
- `tls-version-min 1.4 or-highest` and `<crl-verify>` with 2.4 were refused, although OpenVPN accepts them.
- README: which client can pose as the server; the effect of `remote-cert-tls client`; `verify-x509-name` needs `name`; `remote-cert-tls` needs a Key Usage; the account in `user` must be able to read the CRL.

**Open:**

- Numbers of parameters are checked against all versions together, and `ignore-unknown-option` counts for the whole text.
- Not reported, although OpenVPN does not start: `secret` with 2.7 without `allow-deprecated-insecure-static-crypto`; `username-as-common-name` or `auth-user-pass-optional` without a login method.
- `verb 7abc` is 7 for OpenVPN up to 2.6 and `NOT-JUDGED` here.
- `crl-verify DIR dir` and a later `crl-verify FILE`: OpenVPN keeps the directory mode. Only `REPLACED` is reported.
- After a NUL byte in a very long line, OpenVPN reads the rest as a new line. The crate reports the length and the NUL byte only.
- `cd /tmp` and relative paths after it give no `TMP-PATH`.
- `setenv` with other names, `echo`, `parameter` and `static-challenge` can hold secrets without a finding.
- `rustfmt` was not run; some lines are probably laid out differently.
