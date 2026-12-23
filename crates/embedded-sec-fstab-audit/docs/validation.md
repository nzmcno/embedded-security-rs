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
3. BusyBox as built for the image: `nosuid`, `NOSUID`, an unknown option, `user`, `bind` with options, order of parent and child.
4. systemd: order of parent and child, of a bind mount and its original, of an overlay and its layers; a repeated mount point.
5. Whether `mount -a` and systemd apply a line with `remount`.
6. tmpfs without `mode` and `size`; FAT with `umask` after `fmask`; devtmpfs with `mode`.
7. Measure type sizes, stack use and the time for the work limit on `xtensa-esp32s3-none-elf`, and update the README.

## Authored tests

- `src/text.rs`: lines, escapes, splitting, octal numbers, paths, misleading characters.
- `src/entry.rs`: fields, commas, switches in both orders and with values, the weaker of two, users, passwords in names, sources and comments.
- `src/family.rs`: types, options that are known, not judged or unknown.
- `src/place.rs`: mount points and spellings, relations of paths, demands.
- `src/special.rs`: sizes, masks in both orders.
- `src/finding.rs`: messages, full list.
- `tests/syntax.rs`: malformed and unusual lines, encodings, long lines, empty text, work limit, price of long paths.
- `tests/mounts.rs`: protections by mount point, hints, users, writable partitions, overlays, bind mounts for every reader and in both orders, `noauto` and removable originals, remounts, repeated and hidden mounts, missing lines.
- `tests/types.rs`: tmpfs, ramfs, devtmpfs, devpts, proc, debugfs, USB, FAT, swap, dm-verity.
- `tests/network.rs`: NFS, SMB, sshfs, 9P, FUSE, passwords.
- `tests/typical.rs`: the three typical tables of the README.
- `tests/redaction.rs`: output for intact, damaged and truncated texts, searched for every run of eight characters of the values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, output independent of names, `suid` on removable media is always reported.
- `fuzz/fuzz_targets/audit_text.rs`: line numbers in range, consistent counts for every reader.

Every finding code occurs in the expected results. 32 unit tests, 63 integration tests (4 of them property tests), 1 doc test, 1 fuzz target.

## Static review (independent)

Reviewer: reviewer-75. Date: 2026-12-23. By reading and by tracing expected results by hand. Nothing was compiled or executed; validation stays **NOT_RUN**.

**Checked:** all source, test, example and fuzz files for compile errors under Rust 1.81; order and state of options; `remount`, `bind` and overlay lines for each reader; the work budget; options, defaults and versions against the manual pages named in the specification and the help text of BusyBox; severities against `uboot-env-audit`, `kernel-config-audit` and `account-file-audit`; `src/text.rs`, `src/entry.rs` and `src/family.rs` against the two LGPL crates (see `THIRD_PARTY_NOTICES.md`).

**Fixed:**

- `/data /data none remount,bind,rw` took over the `nosuid,nodev,noexec` that it clears, and was silent.
- A bind mount took protections from a mount that comes later, has `noauto`, or lies hidden below a later one. Silent as well. An upper layer counted as in memory for the same reason.
- A bind mount of removable or remote content was judged by its mount point only.
- `nosuid=recursive` and `ro=vfs` counted for every reader, `nosuid=vfs` although it does not exist.
- `curlftpfs#HOST` with the type `fuse` had no finding, `fuse.curlftpfs` had one. An unknown FUSE program had none.
- `mode=777` on devtmpfs was a known option without a judgement.
- `user=NAME:PASSWORD` of curlftpfs and `key=...passwd=` of eCryptfs were not reported as passwords.
- One entry with a very long path could cost far more work than the budget says.
- Severities: ignored corruption with dm-verity, and NFS without protection, on system directories.
- One expected result was wrong and was changed: an overlay before the tmpfs of its upper layer. Three changed with the severities and with the unknown FUSE program.

**Open:**

- What a reader does with a `remount` line at start, and what BusyBox does with options that it does not know or in other letter case, is not documented in the sources read.
- That systemd orders a bind mount after its original is general knowledge. For an overlay, `systemd.mount(5)` suggests `x-systemd.requires=`, so the upper layer may not be on the tmpfs; the finding is then Low instead of Medium.
- Whether devtmpfs takes `mode` on a mount is not certain; the finding can be too strict.
- `passphrase_passwd_fd=` is a number, but counts as a password.
- `umask` of FUSE programs and `username=NAME%PASSWORD` in a comment are not judged.
- SMB without protection on system directories stays Low and Medium, unlike NFS.
