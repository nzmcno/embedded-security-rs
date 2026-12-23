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
cargo run --example audit_fstab
cd fuzz && cargo +nightly fuzz run audit_text -- -max_total_time=300
```

## Comparison with real readers

In a virtual machine of your own, never on the device itself, with an extra `fstab` (`mount -a -T FILE` of util-linux) and file systems in image files. Compare with `/proc/self/mountinfo`.

1. util-linux: contrary options in both orders, `user` with `suid`, late `defaults`, unusual escapes, quoted commas, extra fields, carriage return, NUL byte, 1024 bytes and more.
2. util-linux before and after 2.27: options next to `bind` and `rbind`, and whether options of the original mount stay.
3. BusyBox as built for the image: `nosuid`, `user`, `bind` with options, order of parent and child.
4. systemd: order of parent and child, a repeated mount point.
5. tmpfs without `mode` and `size`; FAT with `umask` after `fmask`.
6. Measure type sizes, stack use and the time for the work limit on `xtensa-esp32s3-none-elf`, and update the README.

## Authored tests

- `src/text.rs`: lines, escapes, splitting, octal numbers, paths, misleading characters.
- `src/entry.rs`: fields, commas, switches in both orders, users, passwords in names, sources and comments.
- `src/family.rs`: types, options that are known, not judged or unknown.
- `src/place.rs`: mount points and spellings, relations of paths, demands.
- `src/special.rs`: sizes, masks in both orders.
- `src/finding.rs`: messages, full list.
- `tests/syntax.rs`: malformed and unusual lines, encodings, long lines, empty text, work limit.
- `tests/mounts.rs`: protections by mount point, hints, users, writable partitions, overlays, bind mounts for every reader, repeated and hidden mounts, missing lines.
- `tests/types.rs`: tmpfs, ramfs, devpts, proc, debugfs, USB, FAT, swap, dm-verity.
- `tests/network.rs`: NFS, SMB, sshfs, 9P, FUSE, passwords.
- `tests/typical.rs`: the three typical tables of the README.
- `tests/redaction.rs`: output for intact, damaged and truncated texts, searched for every run of eight characters of the values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, output independent of names, `suid` on removable media is always reported.
- `fuzz/fuzz_targets/audit_text.rs`: line numbers in range, consistent counts for every reader.

Every finding code occurs in the expected results.
