# Specification: embedded-sec-device-tree-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED (self-review, reviewer-67) |
| Validation | NOT_RUN |
| Owner | agent-65 |

## Problem

A flattened device tree blob (DTB) decides two things that nobody sees in a working boot:

1. The **control tree** of U-Boot holds the public keys for verified boot. Without a `/signature` node, or with
   keys that are not marked as required, U-Boot boots unsigned images and says nothing. `/config` can also open
   the console or replace the boot command.
2. The tree for **Linux** holds the kernel arguments, says which serial and debug hardware is enabled, and lists
   reserved memory. Development settings and random seeds often stay in it.

The owner needs an offline answer for a blob from the own device or firmware image.

## Non-goals

- No signature verification, no check of the key numbers, no statement that a boot chain is secure.
- No check against bindings (`dt-schema` does that), no pin or clock checks, no comparison of two trees.
- No editing, no overlays (`.dtbo`), no device tree source.
- No memory reservation block, `memory` nodes or `initrd` addresses.
- No unpacking: a compressed, encrypted or sparse image has to be unpacked first.

## Evidence of gap

Checked 2026-12-23 through the crates.io API (queries `device tree`, `devicetree`, `flattened device tree`, `fdt`,
`dtb`, `device tree audit`, `dts`, `devicetree security`, `u-boot`, `dtb lint`, `device-tree validate`, `bootargs`,
`kernel command line audit`, `dtb audit`, `u-boot signature`, `fdt signature key`). Negative results are not proof of
absence.

### Crates that judge a device tree

The first keyword search for this task found none. This one found two partial ones:

| Crate | License | What it does | What is missing |
|---|---|---|---|
| `kawal` 0.3.0 (2026-11-24), https://crates.io/crates/kawal | Apache-2.0 | Host tool for Android kernel merges. `dt-check` runs `dtc` and `fdtoverlay`, then checks the text: overlap of reserved memory, regulator limits, eight debug arguments in `bootargs` | Needs std and external programs; no `/signature`, `/config`, shells, seeds, consoles; contains checks for one phone |
| `bitvex` 0.3.1 (2026-05-31), https://crates.io/crates/bitvex | SSPL-1.0 | Reads `status = "disabled"` to filter CVE lists | Another purpose; licence not usable here |

`dtective` 0.3.0 (Apache-2.0) debugs device tree builds. No crate was found that judges the control tree of U-Boot.

### Parsers

| Crate | License | Rust | Assessment |
|---|---|---|---|
| `dtoolkit` 0.6.0, https://crates.io/crates/dtoolkit | Apache-2.0 OR MIT | 1.88 | Best general parser: `no_std`, depth limit 64. Version 17 only. Rejects the whole tree at the first defect |
| `device_tree_blob` 0.2.0, https://crates.io/crates/device_tree_blob | MIT OR Apache-2.0 | 1.88 | Sound and bounded by its documentation (partly read). Refuses a property after a subnode, more than 64 levels, blocks that overlap |
| `fdt-rs` 0.4.5 | MIT | none | `unsafe` constructor (assessed for `fit-image-inspect`) |
| `hermit-dtb` 0.1.1 | MIT OR Apache-2.0 | none | `unsafe` constructor, `unwrap` on input (same) |
| `fdt-raw` 0.3.0 | MIT OR Apache-2.0 | edition 2024 | Ends silently at a defect (same) |
| `fdt-edit` 0.2.3 | MIT OR Apache-2.0 | edition 2024 | Editor on top of `fdt-raw`, allocates |
| `hfdt-rs` 0.1.0 | MIT | edition 2024 | `unsafe` constructor from a pointer, `panic!` on input |
| `moa_fdt` 0.8.0 | Apache-2.0 | 1.97 | Toolchain too new |
| `device_tree` 1.1.0 (2016) | MIT | none | Builds an allocated tree |
| `device_tree_parser` 0.4.0 | MIT | edition 2024 | Not assessed further |
| `fdt` 0.2.0-alpha3, `flat_device_tree` 3.1.1, `fdt-parser`, `lfdt` 0.1.0 | MPL-2.0 | | Not allowed by `standards/licensing.md` without review |
| `mzd-boot-kexec` 0.4.1 | GPL-3.0-or-later | 1.75 | Not allowed |

**Decision: CREATE, with a small reader of its own.** The two sound parsers need Rust 1.88 (floor here: 1.81), and they
refuse exactly the trees that this audit has to report: duplicates, a property behind a subnode, overlapping blocks,
damage near the end. The answer also depends on which of two equal names libfdt takes. The reader is adapted from
`embedded-sec-fit-image-inspect` in this repository. Packages here do not depend on each other.

## Facts and where they come from

U-Boot was read at v2026.10, and in part at v2025.10 and v2027.01-rc5. Linux was read at v7.3. libfdt was read in the
main branch of `dtc` under BSD-2-Clause. U-Boot and Linux are GPL: facts only.

| Fact | Source |
|---|---|
| Header, tokens, order of properties and subnodes | Devicetree Specification v0.4, chapter 5 |
| Version 16 has no size of the structure block; libfdt then reads up to the total size, for names too | libfdt `fdt.c`, `fdt_ro.c` |
| libfdt does not check whether blocks overlap | libfdt `fdt.c`, `fdt_check_header` |
| First matching node, `name` also finds `name@unit`; first property; none behind a subnode | libfdt `fdt_ro.c`; Linux `drivers/of/fdt.c` keeps the order of properties, `base.c` takes the first |
| No `/signature` node: the check succeeds without a signature | U-Boot `boot/image-fit-sig.c` |
| `required` is compared with `conf` and `image`; anything else is skipped | same |
| `required-mode` other than `any` means all | same |
| `CONFIG_FIT_REQUIRE_CONFIG_SIGS` (seen in v2027.01-rc5, off by default) changes that | `boot/Kconfig` |
| `/image/pre-load/sig`: header signature, forced only by `mandatory = "yes"` | `boot/image-pre-load.c`, `include/image.h` |
| `/config/bootdelay` replaces the variable `bootdelay` | `common/autoboot.c` |
| `/config/bootcmd` replaces `bootcmd`; a text without NUL counts as missing | `common/cli.c`, `drivers/core/ofnode.c` |
| `/config/bootsecure` not 0: one command, no shell, no key check, no return | `common/cli.c`, `common/main.c` |
| `/config/load-environment` 0: compiled-in environment only; default 1 | `common/board_r.c` |
| A number is the first four bytes; a shorter value counts as missing | `drivers/core/ofnode.c` |
| With a live tree (`CONFIG_OF_LIVE`), `/config` is found only by its exact name | `drivers/core/of_access.c` |
| An image taken by name (`bootm <address>:<image>`) skips the signature of the configuration; so does `verify=no` | `boot/image-fit.c`, `boot/bootm.c` |
| The variable `pre_load_sig_info_path` replaces the path `/image/pre-load/sig`; without a node there is no check | `boot/image-pre-load.c` |
| `required-mode` is not in v2020.10, but in v2021.01 | `common/image-fit-sig.c` at these tags |
| U-Boot replaces `/chosen/bootargs` if its variable `bootargs` is set | `boot/fdt_support.c` |
| U-Boot keeps a `kaslr-seed` that is not zero | same |
| arm64 takes `kaslr-seed` as the offset source and clears it; `rng-seed` goes to the random number generator | Linux `arch/arm64/kernel/pi/kaslr_early.c`, `drivers/of/fdt.c`; `chosen.yaml` of dt-schema |
| `rng-seed` of any content is mixed in, and counted as random unless `random.trust_bootloader` is off | Linux `drivers/of/fdt.c`, `drivers/char/random.c` |
| Without `console=` and a console from the tree, the first console that registers is used | Linux `kernel/printk/printk.c` |
| `ignore_corruption` and `check_at_most_once` weaken dm-verity, in any case of letters | Linux `drivers/md/dm-verity-target.c`; systemd-veritysetup-generator(8) |
| `selinux=` and `enforcing=` take 0 or 1; defaults 1 and 0 | docs.kernel.org, `admin-guide/kernel-parameters`, v7.4.0 |
| systemd, dracut and initramfs-tools do not stop at `--` | systemd v257 `src/basic/proc-cmdline.c`, `dracut-lib.sh` of dracut, `init` of initramfs-tools 0.140 |
| `sysctl.*=` writes a setting of `/proc/sys` before init starts; `.` and `/` are both separators. `sysrq_always_enabled` overrides `kernel.sysrq` | same |
| `kernel.sysrq`: 0 off, 1 every function, otherwise a mask: 2 log level, 4 keyboard, 8 dumps, 16 sync, 32 read-only, 64 signals, 128 restart, 256 nicing. On a serial console the key is a break | docs.kernel.org, `admin-guide/sysrq`, v7.4.0 |
| Values of `randomize_va_space`, `unprivileged_bpf_disabled`, `suid_dumpable`, `protected_symlinks`, `protected_hardlinks` | docs.kernel.org, `admin-guide/sysctl/kernel` and `fs`, v7.4.0 |
| Kernel arguments: quotes, white space (0xA0 too), first `=` that is not the first character, `--` | Linux `lib/cmdline.c`, `init/main.c`, `lib/ctype.c` |
| `bootargs` ends at the first NUL; without one it loses its last byte | Linux `drivers/of/fdt.c` |
| `stdout-path`, then `linux,stdout-path`, selects the console if there is no `console=` | Linux `drivers/of/base.c`, `kernel/printk/printk.c` |
| Enabled: no `status`, `okay` or `ok`. Everything else is off | Linux `drivers/of/base.c`; values: Devicetree Specification 2.3.4 |
| `/reserved-memory` is ignored if its cell counts differ from the root node or `ranges` is missing; only the first entry of `reg` is used | Linux `drivers/of/of_reserved_mem.c` |
| Names in `compatible` for debug, trace and firmware | Linux bindings listed in `THIRD_PARTY_NOTICES.md` |

The section number of `status` was taken from the specification's chapter 2 source and not checked in the printed text.

## Public API (sketch)

```rust
pub enum Purpose { ControlTree, LinuxTree, Both }

pub fn audit<'a>(dtb: &'a [u8], purpose: Purpose, context: &Context) -> Result<Report<'a>, Error>;
pub fn find_trees(data: &[u8]) -> FoundTrees<'_>;

impl<'a> Report<'a> {
    pub fn findings(&self) -> impl Iterator<Item = &Finding<'a>> + '_;
    pub fn finding(&self, kind: FindingKind) -> Option<&Finding<'a>>;
    pub fn highest_severity(&self) -> Option<Severity>;
    pub fn is_complete(&self) -> bool;
    pub fn dropped(&self) -> u32;
    pub fn enforcement(&self) -> Enforcement;
    pub fn boot_delay(&self) -> Option<i32>;
    pub fn keys(&self) -> impl Iterator<Item = Key<'a>> + 'a;
    pub fn tree(&self) -> &Tree<'a>;
}
```

`Purpose` has no default. `Context` holds the stage of the device, whether autoboot needs a key string, and the work
budget.

## Input/output formats

Input: bytes that begin with a DTB of version 16, 17 or a later compatible one. `find_trees` finds the place in a larger
file, such as an SPL image with the tree behind the code.

Output: findings with a code, a severity, a name from the crate's own tables where useful, a count and the first
place. Values are never shown: no kernel arguments, no boot command, no seeds.

## Findings

Severities are the judgement of this project. "Stage" means: production Medium, not stated Low, development Info. For the
same fact they equal those of `fit-image-inspect` and `uboot-env-audit`.

| Code | Finding | Severity | Not judged |
|---|---|---|---|
| DTA-001 | Input shorter than the total size in the header | Medium | |
| DTA-002 | Structure block damaged; the rest was not read | High | yes |
| DTA-003 | Bytes in the structure block after its end token | Low | |
| DTA-004 | Property after a subnode (libfdt does not see it) | High | |
| DTA-005 | Structure and strings block overlap | Medium | |
| DTA-006 | Node that is judged exists twice, also with a unit address | High | |
| DTA-007 | Property that is judged occurs twice in a node | High | |
| DTA-008 | Property that is judged is malformed, or goes on after its end | Medium | yes |
| DTA-009 | Work budget used up | High | yes |
| DTA-010 | The tree has content for the other purpose, which was not judged | Info | yes |
| DTA-011 | Control tree: no key for signed images | High | |
| DTA-012 | Keys, but none is required | High | |
| DTA-013 | Keys required for images only | High | |
| DTA-014 | `required` with a value that U-Boot ignores | High | |
| DTA-015 | Key not required, next to others that are | Info | |
| DTA-016 | One of several required keys is enough | Low | |
| DTA-017 | `required-mode` not known to U-Boot | Low | |
| DTA-018 | Key incomplete, contradictory or of unknown algorithm | Medium | |
| DTA-019 | Key with a weak hash or an RSA modulus below 2048 bits | Medium | |
| DTA-020 | A key is required; whether the build checks it and this tree is protected is not visible | Info | yes |
| DTA-021 | Pre-load signature is mandatory | Info | |
| DTA-022 | Pre-load signature is not mandatory | Medium | |
| DTA-023 | Console can stop the boot (`bootdelay` 0 or more) | Medium; keyed Low; not keyed High; development Info | |
| DTA-024 | Boot stops at the prompt (`bootdelay` -1, or an empty `bootcmd`) | High; development Info | |
| DTA-025 | `bootdelay` with no documented meaning | Medium | yes |
| DTA-026 | No usable `bootdelay` in `/config`: environment or build decides | Info | yes |
| DTA-027 | `bootcmd` in `/config`; its content is not judged | Info | yes |
| DTA-028 | `bootsecure` is set | Info | |
| DTA-029 | `bootsecure` without `bootcmd`: the command comes from the environment | Medium | |
| DTA-030 | U-Boot loads its stored environment | Info | yes |
| DTA-031 | Seed stored in the tree | Medium; `kaslr-seed` of zeros Info | |
| DTA-032 | No kernel arguments in this tree | Low | yes |
| DTA-033 | Kernel arguments of 1024 bytes or more | Low | |
| DTA-034 | Kernel argument looks like a secret | High | |
| DTA-035 | Shell instead of init | High | |
| DTA-036 | Another program instead of the usual init | Low | |
| DTA-037 | Rescue mode or shell | High | |
| DTA-038 | Root file system writable, no integrity check visible | Medium | |
| DTA-039 | No integrity check of the root file system visible | Low | |
| DTA-040 | Root file system on the network | High | |
| DTA-041 | Kernel protection switched off or weakened, or dm-verity weakened | Medium; access control and integrity High; a part of a protection Low, see below; `sysctl.*=`: see below | |
| DTA-042 | Kernel debugger | High; development Info | |
| DTA-043 | Kernel console | Stage | |
| DTA-044 | Kernel prints more than usual | Info | |
| DTA-045 | Kernel parameter not judged | Info | yes |
| DTA-046 | Console from `stdout-path` | Stage | |
| DTA-047 | Debug, JTAG or trace node enabled | Stage | |
| DTA-048 | Serial port enabled | Info | |
| DTA-049 | `status` value that the specification does not define | Low | |
| DTA-050 | Reserved memory regions overlap | Medium | |
| DTA-051 | Reserved memory that Linux may not reserve | Medium | yes |
| DTA-052 | Interface to secure firmware | Info | |
| DTA-053 | Kernel arguments, but no console named: Linux takes the first one that registers | Stage | |
| DTA-054 | SysRq key enabled | `sysrq_always_enabled`: Medium; `sysctl.kernel.sysrq=`: see below; development Info | |
| DTA-055 | Value of a kernel parameter has no documented meaning | Medium | yes |
| DTA-056 | A double quote in the kernel arguments is never closed | Medium | |

Low in DTA-041: `init_on_free=0`, `proc_mem.force_override=always`, `iommu.strict=0`, `kvm.nx_huge_pages=off`,
`debug_boot_weak_hash`, `loadpin.exclude=`, `intremap=off` or `nosid`, `nointremap`, `pci=disable_acs_redir=`,
`efi=no_disable_early_pci_dma`, `slab_merge`, `slub_merge`, `mem_encrypt=off`, `nopku`, and these values, which keep a part
of the protection: `spectre_bhi=vmexit`,
`spec_rstack_overflow=microcode` or `ibpb-vmexit`, `tsa=user` or `vm`, `indirect_target_selection=vmexit`, `rodata=noalias`,
`intel_iommu=igfx_off`, `tboot_noforce` or `nobounce`. For these parameters a value that is not documented gives DTA-055: `nobp`,
`kvm-intel.vmentry_l1d_flush`, `kvm.nx_huge_pages`, `proc_mem.force_override`, `checkreqprot`, `iommu.passthrough`, `iommu.strict`,
`stack_guard_gap`. DTA-042 also covers `xmon`, `ohci1394_dma=early` and `firewire_ohci.remote_dma`. DTA-045 also covers
`bpf.keyring_unsealed`, `initcall_blacklist`, `module.sig_enforce=0` and `dm_verity.require_signatures=0`. Reasons for each
parameter are in the design notes of the crate.

`selinux=`, `enforcing=` and `apparmor=` with the number 0 give DTA-041, with the number 1 nothing. Numbers can be decimal,
hexadecimal (`0x`) or octal (leading 0). Anything else (`2`, `no`, `on`, no value behind `=`) gives DTA-055, because only
0 and 1 are documented. `cfi=` is a list with commas; `off` and `warn` (report only) give DTA-041 wherever they stand.

After `--` the kernel stops, but systemd, dracut and the scripts of initramfs-tools read all of `/proc/cmdline`. Judged
there: words for init, `systemd.*`, `rd.*`, `init`, `break`, `root`, `nfsroot`, `rw`, and names that look like a secret.

Settings of `/proc/sys`, as `sysctl.NAME=` with `.` or `/` as separators. The severities are those of
`sysctl-config-audit.md`:

| Setting | Value: severity |
|---|---|
| `kernel.sysrq` | DTA-054. 0: nothing. 1, or a mask with 8 or 64: Medium. Mask of only 16, 32 and 128: Info. Other mask up to 511: Low |
| `kernel.randomize_va_space` | DTA-041. 0: Medium. 1: Low. 2: nothing |
| `kernel.unprivileged_bpf_disabled` | DTA-041. 0: Medium. 1, 2: nothing |
| `fs.suid_dumpable` | DTA-041. 0: nothing. 1: High. 2: Low |
| `fs.protected_symlinks`, `fs.protected_hardlinks` | DTA-041. 0: Medium. 1: nothing |

Any other value of these settings gives DTA-055, also a number with a leading 0 whose octal and decimal readings differ.
Other settings, and a setting without `=`, give DTA-045.

DTA-034 is judged by the name of the argument, and for the whole list by a URL with a password or a private key in PEM
form.

The level "MD5, SHA-1 and RSA below 2048 bits are weak" follows `fit-image-inspect` (RFC 6151, NIST SP 800-131A Rev. 2; not
opened again for this task).

## Invariants

- No panic, `unsafe`, recursion or allocation on any input.
- Reading the tree is one linear pass. Every other walk is paid for from one budget before it starts.
- DTA-011 to DTA-030 appear only if the caller says that the blob is a control tree.
- `Enforcement` is `Unknown` for a tree that is damaged, ambiguous around the keys, not judged as control tree, or if
  the budget ran out.
- No value from the tree is shown except node names.

## Resource limits (estimates)

`Context::DEFAULT_WORK` is 4,000,000 units, about one per token. `Report` has 48 slots for findings: about 4.7 KiB on
64-bit and 3.4 KiB on 32-bit targets (counted by hand). During the audit there can be two copies on the stack.

## Error model

`Error` (`#[non_exhaustive]`, `Copy`): `Truncated`, `BadMagic`, `UnsupportedVersion`, `BadTotalSize`, `BlockOutOfBounds`,
`Misaligned`, `NoRootNode`. Later defects are findings.

## Dependencies / features

None. Dev: `proptest = "1"`. Fuzz: `libfuzzer-sys = "0.4"` in a separate crate.

## Licensing rationale

Independent work, MIT OR Apache-2.0. The tree reader, the text type, the table of kernel parameters and the secret name
rules are adapted from two packages of this repository with the same licence. Names of nodes, properties and
parameters are interface facts. No text or code was taken from U-Boot, Linux or the binding documents.

## Threat model

The blob is attacker-controlled. Considered: offsets and lengths outside the blocks, overlapping blocks, missing
terminators, unknown tokens, deep nesting, duplicates, unit addresses, properties behind subnodes, very many nodes,
regions or arguments (budget), control characters in names (escaped), a list of findings that is flooded (severe
findings stay). Not covered: a control tree that is replaced later. Its protection is outside the blob.

## Synthetic examples

1. Control tree with one key, `sha256,rsa2048`, `required = "conf"`, `bootdelay = <(-2)>`, `load-environment = <0>`: only
   DTA-020.
2. The same without `/signature`: DTA-011. The same blob audited as `LinuxTree`: no DTA-011.
3. Linux tree with `bootargs = "root=/dev/mmcblk0p2 init=/bin/sh"`: DTA-035, DTA-039 and, without `stdout-path`, DTA-053.

## Acceptance cases

- The examples give exactly the listed findings.
- Every finding kind is triggered by a test.
- Truncation at every length never panics.
- First node and first property count; the second gives a finding.
- Budget zero gives DTA-009 and `Enforcement::Unknown`.
- Property tests and a fuzz target.

## Validation status

NOT_RUN.
