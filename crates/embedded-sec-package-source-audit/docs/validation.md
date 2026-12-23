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
cargo run --example audit_sources
cd fuzz && cargo +nightly fuzz run audit_files -- -max_total_time=300
```

## Comparison with the package managers

On a test device of your own, with a repository of your own.

1. apt: `apt-config dump` with the texts in `src/apt/conf.rs`. Are damaged statements read in the same way? What do `#` behind a statement and a missing `;` do?
2. apt: `AllowUnauthenticated "False"`, `Enabled: No`, `trusted="yes"`, an address in quotation marks, `trusted=Yes`, `trusted=enable`, `Trusted: no` followed by ` yes`, two `Trusted` fields in a stanza.
3. apt: a line with only blanks between two fields. Does it end the stanza?
4. apt: a `signed-by` with a fingerprint, in Debian 13 and in unstable.
5. opkg of OpenWrt: `option check_signature 0`, `option force_checksum 0`, `option no_check_certificate`, `option force_signature`, quotation marks around names and values, `[trusted=yes]`, `src/gz/trusted`, and the name of the option for the script that checks signatures.
6. opkg of Yocto: `option check_signature` without a value and with `yes`; the same option twice; the order of files.
7. apk-tools 3: `allow-untrusted=no`, `allow-untrusted=true`, `--allow-untrusted` and comments in `/etc/apk/config`.
8. All: a carriage return, a NUL byte, a byte order mark.
9. The files of an image: read the findings and look for wrong ones.
10. Measure type sizes, stack and flash use on `xtensa-esp32s3-none-elf`, and update the README.

## Authored tests

- `src/text.rs`: lines, words, quotation marks, encodings.
- `src/input.rs`: order of files, files that replace others, first lines, form, `Debug`.
- `src/names.rs`: similar names, yes and no.
- `src/address.rs`: exposure, plain transport, the same place, logins.
- `src/place.rs`, `src/command.rs`: places, programs in commands.
- `src/apt/conf.rs`: forms of the manual, comments, directives, damaged statements, limits.
- `src/apt/settings.rs`: origins, paths of options.
- `src/finding.rs`: messages, full list, repeated findings, severities.
- `tests/opkg.rs`, `tests/apt_sources.rs`, `tests/apt_conf.rs`, `tests/apk.rs`: options, sources and values of each package manager.
- `tests/files.rs`: number, names, formats, encodings, limits, several package managers.
- `tests/typical.rs`: the typical files of the README.
- `tests/redaction.rs`: output for intact, damaged and truncated texts, searched for every run of eight characters of the values.
- `tests/properties.rs`: no panic on arbitrary bytes and likely texts, consistent counts, weak settings are found behind any text, order of files.
- `fuzz/fuzz_targets/audit_files.rs`: lines in range, consistent counts, weak settings are found behind any text.

Every finding code occurs in the expected results. 28 unit tests, 54 integration tests (5 of them property tests), 1 doc test, 1 fuzz target.

## Static review (independent)

Reviewer: reviewer-93. Date: 2026-12-23. Method: reading and tracing by hand. **Nothing was compiled or run.**

Checked: all of `src`, `tests`, `examples` and `fuzz` for Rust 1.81, panics, endless loops, growth of work and text of the input in outputs; options, defaults, values, scopes, names and order of files against the manuals of apt 3.3.9, aptitude, opkg and apk-tools 3 and against messages of commits; severities; the repair table.

Fixed:

- opkg of OpenWrt or unknown: `force_checksum 0` and other switches with `0` that lower a check gave only a Medium note. They count as on.
- opkg: a signed list with `force_checksum` counted as protection when the certificate is not checked. `'force_checksum'` in quotation marks was only an unknown option. An option for another verifier was one as well. `http_timeout` was reported although it exists.
- opkg of Yocto: `force_signature` and `no_check_certificate` were High and Low findings about a check, but its manuals have neither.
- apt: `trusted="yes"` and a trusted source with its address in quotation marks were only Medium.
- apt: `AllowInsecureRepositories` below `Binary::` and `Verify-Peer` for one host stayed Medium and Low, also when nothing asked or a source was trusted. `AllowUnauthenticated` below `Binary::` was High also for local sources.
- apt: `RootDir`, `Dir::Bin::Methods`, `Assert-Pubkey-Algo`, `SSLKey`, `DSelect::Options` and `Ignore-Trust-Violations` gave nothing. `TrustCDROM` was less serious than `trusted=yes` for the same disc.
- apk: `allow-untrusted=true` was only Medium.
- Hooks: a program in `/tmp` behind `/usr/bin/env`, `nice -n 5` or `timeout 10` was only Info.
- Repair table: advice for opkg was mixed for both variants, `ssl_ca_file` is only for Yocto, apk was missing, and the key file has to be readable for `_apt`.
- Tests: the headers of keys were divided in the wrong place.

Open:

- Whether apt accepts `"False"` and `Enabled: No` is not documented. They give a finding, which is probably too severe but not harmful.
- The name of the OpenWrt option for the verifying script, and whether `force_signature`, `no_check_certificate` and `[trusted=yes]` work in its files.
- Settings for one program or host are judged where they stand, also if a later line replaces them.
- The value of `Assert-Pubkey-Algo`, and paths in `Acquire::gpgv::Options`, are not judged.
