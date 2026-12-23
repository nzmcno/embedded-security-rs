# Report agent-65 — device-tree-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No repository scripts and no
state-changing git commands. Only owned paths were written. Used in the shell besides reading: downloads of public
sources and crates into the scratch directory, crates.io queries, `cp` and `cmp` for the licence files, `mkdir`, `grep` and
`awk` checks, and short inline Python (`python3 -I -c`) to read JSON and HTML from crates.io and to split one byte string.

## Decision

| Capability | Decision | Output |
|---|---|---|
| device-tree-audit (P2) | CREATE `embedded-sec-device-tree-audit` | crate, `specifications/device-tree-audit.md`, `tasks/device-tree-audit.md` |

- The claim "no crate judges a device tree" is not quite right. `kawal` 0.3.0 checks debug arguments and the overlap of
  reserved memory on a host, with `dtc`. `bitvex` 0.3.1 uses `status` to filter CVE lists. Neither looks at U-Boot keys.
- `dtoolkit` 0.6.0 and `device_tree_blob` 0.2.0 are sound, but need Rust 1.88 and refuse damaged or unusual trees. The reader
  is adapted from `embedded-sec-fit-image-inspect`, the table of kernel parameters from `embedded-sec-uboot-env-audit`.

## Sources read

U-Boot v2026.10 (some files also v2025.10 and v2027.01-rc5), Linux v7.3, libfdt, Devicetree Specification, `chosen.yaml` of
dt-schema. The list with licenses is in the package's `THIRD_PARTY_NOTICES.md`. A few Linux files came from the
master branch, because GitHub limited the downloads: `lib/cmdline.c`, `init/main.c`, `kernel/params.c`,
`drivers/char/random.c`, `kaslr_early.c`, `of_reserved_mem.c` and some bindings.

## Results that differ from what one might expect

- A node `signature@0` in front of `/signature` hides all keys, because libfdt finds it for the name `signature`.
- U-Boot keeps a `kaslr-seed` that is not zero. A seed in the image stops it from making a fresh one.
- `console=null` also keeps Linux from using `stdout-path`.
- `/config/bootsecure` skips the look for a key, so `bootdelay` has no effect. Without `/config/bootcmd`, the command
  still comes from the environment.
- Linux v7.3 reserves only the first entry of `reg` in `/reserved-memory`, and only logs an overlap.
- `/image/pre-load/sig` without `mandatory = "yes"` accepts images without the signature header.

## Choices

- `Purpose` is a required argument. `DTA-020` stands next to every required key, so that a good result is no proof.
- A missing key is not reported for a damaged tree, and `Enforcement` is then `Unknown`.
- Severities agree with the two sibling packages for the same facts.
- One finding for each kind and subject, 48 at most. Severe ones replace weaker ones.

## Static self-review

The code was checked by reading, and the expected values of the tests were traced by hand. Every finding kind occurs in
an integration test. Fixed on the way:

1. An all-zero `kaslr-seed`, a common placeholder, was Medium. Now Info.
2. The doc links to `audit` could mean the module or the function.
3. The type of an empty list of kernel arguments was left to inference. Now written out.
4. Two test comparisons with an empty array could have needed a type.

## Registry record

```json
{"id":"device-tree-audit","priority":"P2","decision":"CREATE","evidence":["https://crates.io/crates/dtoolkit","https://crates.io/crates/device_tree_blob","https://crates.io/crates/fdt-rs","https://crates.io/crates/fdt-raw","https://crates.io/crates/hermit-dtb","https://crates.io/crates/kawal","https://crates.io/crates/bitvex"],"gap":"Parsers exist, but the sound ones need Rust 1.88 and refuse unusual trees; none found that judges U-Boot control trees, or kernel arguments, seeds and debug nodes in a blob, in no_std","target":"PORTABLE_NO_STD","license_review":"PENDING","owner":"agent-65","repo":"https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-device-tree-audit","dependencies":["proptest 1 (dev) MIT OR Apache-2.0","libfuzzer-sys 0.4 (fuzz only) (MIT OR Apache-2.0) AND NCSA"],"status":"STATIC_REVIEWED","validation":"NOT_RUN","files":32,"tests":"45 unit, 44 integration, 5 property, 1 fuzz target; authored, not run"}
```

`files` counts the package only. The license review is pending because GPL sources were read for facts, and
nobody else has compared the code with them yet.

## Open points

- Nothing was compiled or run, and nothing was compared with a real U-Boot, Linux or `dtc`.
- The debug module of RISC-V is not known to the crate. Its `compatible` was not checked in a source.
- Not judged: overlays, memory reservation block, `silent-console`, the capsule key of UEFI, content of `bootcmd`.
- That older kernels reserve every entry of `reg`, and accept a `status` without NUL, is from memory. Both only
  influence what is reported as unclear.
- `device_tree_parser`, `dtb_parser`, `devicetree-tool`, `psi_device_tree`, `ruvix-dtb` and `libfdt-rs` were seen in the search
  results, but their source was not assessed.
- The severities for MD5, SHA-1 and short RSA keys follow `fit-image-inspect`. RFC 6151 and NIST SP 800-131A were not opened.
- The sizes in the README are counted by hand.
