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
cd fuzz && cargo +nightly fuzz run audit_configs -- -max_total_time=300
```

## Comparison with the real programs

On a test machine of your own, with secrets made for the test:

1. Build hostapd and wpa_supplicant from the commit in the README. Load the texts of `tests/hostapd.rs` and `tests/supplicant.rs` and note which are refused. Each refused text should have a finding, except for the combinations that the README names.
2. For accepted texts, compare the state shown by `hostapd_cli status`, `get_config` and `wpa_cli status` with the findings: open or not, ciphers, key management.
3. Load the annotated `hostapd.conf` and `wpa_supplicant.conf` of the same commit, with all examples enabled in turn. No setting should be reported as unknown, except testing options.
4. Measure type sizes, stack and flash on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/text.rs`: line numbers, line ends, comments and quotes, splitting.
- `src/value.rs`: numbers of both programs, key management methods, ciphers.
- `src/secret.rs`: rules and their limits, all examples, keys, PIN.
- `src/field.rs`, `src/names.rs`: exact names; each name is in one list only.
- `src/finding.rs`: messages, locations, full list, unique codes.
- `src/hostapd.rs`, `src/supplicant.rs`: end of an SAE password, quotes, starts of blocks, versions, forms of text.
- `tests/hostapd.rs`: spellings of `wpa`, ciphers and defaults, secrets, SAE and OWE, management frames, 802.1X, several networks, WEP, WPS, 6 GHz, other drivers, encodings, long lines.
- `tests/supplicant.rs`: defaults and `pmf`, old protocols, open networks, secrets and comments, server verification, login methods, blocks, global settings, encodings, long lines.
- `tests/redaction.rs`: output for intact, truncated and damaged texts and for secrets in wrong places, searched for every run of eight characters of the sensitive values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, output independent of the passphrase, no network without `wpa` is accepted.
- `fuzz/fuzz_targets/audit_configs.rs`: the same counts and the last property on arbitrary bytes.
