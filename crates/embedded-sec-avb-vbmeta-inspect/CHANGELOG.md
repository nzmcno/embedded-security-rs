# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `parse_vbmeta`, `parse_partition`, `parse_footer`: header, blocks, descriptors and footer of AVB 1.0 to 1.4.
- `assess`: 82 findings with stable codes; the caller states the role of the structure and can state key, minimum rollback index and partitions.
- `coverage` and `compare_digest` for one partition; `published_test_key` for the digest of a key.
- Feature `sha2`: compares the stored hash and finds published test keys.
- Independent review: `enforcing=08` and numbers that a kernel cannot read give `AVB-CMDLINE-VALUE-UNCLEAR`; dm-verity options are found in any case; no `AVB-HASHTREE-NOT-STORED` for a hashtree over a single data block. More advice and limits in the README.
- Command lines, aligned with the other packages that judge kernel arguments: new `AVB-CMDLINE-QUOTE-OPEN` for a quote that is not closed; new `AVB-CMDLINE-INIT-REPLACED` (Low) for a first process other than `/init`, which was Info before; `hush` and `sulogin` count as shells, `toolbox` no longer does. Not compiled or run.
- Command lines, after a second review: `enforcing=` and `selinux=` accept only 0 and 1. Other numbers, such as `enforcing=2`, give `AVB-CMDLINE-VALUE-UNCLEAR`; they counted as "on". Options of dm-verity are also found in `systemd.verity_root_options=` and `systemd.verity_usr_options=` and with hyphens; they were only counted as `AVB-CMDLINE-OTHER`. Not compiled or run.
