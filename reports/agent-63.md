# Report agent-63 — avb-vbmeta-inspect

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only
owned paths were written; downloads went to the session scratchpad.

## Decision

| Capability | Decision | Output |
|---|---|---|
| avb-vbmeta-inspect (P2) | CREATE `embedded-sec-avb-vbmeta-inspect` | crate, `specifications/avb-vbmeta-inspect.md`, `tasks/avb-vbmeta-inspect.md` |

`android-doctor` 0.5.1 (MIT) reads and verifies the same data on a host, but has no library. `verity-hash`, `samloader` and
`spdpac` do something else. `avbroot` and `libavb` are not on crates.io.

## Sources

- AOSP `external/avb`, commits `d0168f0691745c7e74c1c2ac6d644feb2f23a63c` (AVB 1.4) and
  `761178607206f4cb2af79ed9eec52d8cbd814adb` (AVB 1.3): README, libavb, `avbtool.py`, two unit tests, `.pem` test keys.
- U-Boot AVB documentation, dm-verity and dm-init documentation.
- **Not opened:** source code of U-Boot and Linux, the `rust` directory of AOSP, `avbroot` except its `Cargo.toml`, and
  `spdpac` except its README (AGPL-3.0-only).

## Decisions the task left open

- The role of the structure is a mandatory argument. A third role, `Embedded`, covers unsigned structures behind a footer.
- No signature verification. The feature `sha2` compares the stored hash and looks for test keys.
- Test keys: five SHA-256 digests, computed from the `.pem` files with `openssl`, `bc`, `xxd` and `shasum`. Three were
  confirmed with published SHA-1 values, two of these also with published SHA-256 values. `testkey_rsa8192` and `testkey_cert_psk`
  rest on the method alone. The ML-DSA test keys were dropped, because the local `openssl` cannot read them.
- No text from the image is in `Debug`, errors or findings. A partition name is printed only through `Display`.
- The digest comparison is in, as it stayed small.
- README advice says what cannot be undone: rollback index, keys, flags.

## Static self-review

The author wrote and reviewed the code, so an independent review is still needed. Every file was checked by reading,
and the expected results in `tests/` were traced by hand against `src/`. Text searches (inline scripts over the files,
no project code was run) showed: 80 codes with the same severity in source, README and specification; 79 codes in the
tests; the digests in `src/key.rs` equal the specification; both licence files equal the root copies.

Changed on the way:

1. `len()` of `VbmetaImage` is called `struct_len()`, because `len` without `is_empty` is misleading.
2. Test cases with byte strings of different lengths got explicit types, to avoid inference problems.
3. A comment in a property test described another case than the code.
4. The redaction test did not reach the last descriptor. Its range was extended.
5. The README now says that libavb accepts some invalid UTF-8 that is reported here.
6. Documentation links to `assess` named both a module and a function; they say `assess()` now.

## Unresolved issues and assumptions

- `AVB-TEST-KEY` is not tested from end to end: the package holds no test key.
- Nothing was compared with output of avbtool or libavb.
- Behaviour of vendor versions of libavb is unknown.
- That `enforcing=`, `selinux=`, `init=` and `androidboot.selinux=` behave as described is general knowledge of the
  author, not checked in a source for this task. The same holds for 0xA0 as a separator.
- The list of hashtree algorithms and the lower limit of 512 bytes for a block are the author's choice.
- Severities, the threshold 4294967295 for a very high rollback index and the limit of 256 descriptors are the author's judgement.
- Sizes and stack use in the README are estimates.
- The licence data of `sha2` and its dependencies was taken from the review for `suit-manifest-inspect`, not read again.
