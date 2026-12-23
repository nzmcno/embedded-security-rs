# embedded-sec-device-tree-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

`no_std` audit of a **supplied** flattened device tree blob (DTB) from your own device or firmware image. It answers
two questions that a working boot does not answer:

- **Control tree of U-Boot or its SPL:** does U-Boot insist on signed images, and what does `/config` set for the
  console and the boot command?
- **Tree for Linux:** do the kernel arguments open a shell or switch protections off, which consoles, serial ports and
  debug nodes are enabled, is a random seed stored, does reserved memory overlap?

**A required key does not make a boot chain secure.** The blob does not show whether the U-Boot build checks
signatures, or whether somebody can replace the control tree itself (`DTA-020`). This crate verifies no signature. It
does not judge overlays or the memory reservation block, and an overlay can change every answer.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (unverified) |

## Features

No Cargo features, no runtime dependencies, no allocation.

## Example

```rust,ignore
use embedded_sec_device_tree_audit::{audit, Context, DeviceStage, Enforcement, Purpose, Severity};

let context = Context::new().with_stage(DeviceStage::Production);
let report = audit(control_dtb, Purpose::ControlTree, &context)?;
for finding in report.findings() {
    println!("{finding}");
    // DTA-013 [high] keys are required for images, not for configurations: /signature
}
if report.highest_severity() >= Some(Severity::High)
    || !report.is_complete()
    || report.enforcement() != Enforcement::Configurations
{
    // do not release
}
```

`examples/audit_tree.rs` does the same for files on a host and finds the trees inside an image.

## What `Enforcement::Configurations` does not say

It says that a key is required for configurations. That protects a device only if all of this holds as well, and the
blob shows none of it:

- U-Boot is built with `CONFIG_FIT_SIGNATURE` (SPL: `CONFIG_SPL_FIT_SIGNATURE`), and nobody can replace the control tree.
- The device starts only configurations of FIT images. `bootm <address>:<image>` takes an image by its name and skips the
  signature of the configuration. Legacy images and other boot commands are not covered either.
- The environment does not have `verify=no`. An environment that somebody can write, or an open console, is enough.
- The U-Boot version checks what it boots. v2025.10 takes the list of signed nodes from the image itself, v2026.10 builds
  it from the configuration. See the README of `embedded-sec-fit-image-inspect`.

A mandatory pre-load signature (`DTA-021`) has conditions too: `bootm` checks it only with
`CONFIG_CMD_BOOTM_PRE_LOAD`, and the variable `pre_load_sig_info_path` can name another node, or one that does not exist.
U-Boot then accepts images without the header.

## Before you change a tree

Following a finding can stop a device from booting. Try each change on a development unit, with a tested way to write the
flash directly. First make sure that signed images boot, and close the console last.

- `required = "conf"`, `mandatory = "yes"`: every image that is not signed with this key is refused, old and rescue
  images included.
- `bootdelay = <(-2)>`: the prompt is then no way to recover. It is also not closed: in the versions read, U-Boot falls back
  to the prompt if the boot command fails (unless `CONFIG_BOOTSTD_PROG` is set), and Ctrl-C can stop commands unless
  autoboot is keyed.
- `load-environment = <0>`: stored settings are gone, such as a changed `bootcmd` or the counters and slots of an update
  system.
- `bootsecure = <1>`: the command must be one command without arguments. If it fails, the device hangs.
- `status = "disabled"`, `console=null`, `/reserved-memory`: a driver, a log or the memory of the secure firmware can depend
  on them.

## The purpose is an input

A blob does not say what it is for. Without `/signature`, a control tree is a hole (`DTA-011`) and a Linux tree is
normal. So `Purpose` has no default. If the tree has content for the other purpose, `DTA-010` says that it was not
judged. Use `Purpose::Both` if one blob serves both, for example if U-Boot hands its own tree to Linux.

- Audit the tree of the **SPL** as well. The SPL checks U-Boot with the keys in its own tree. `find_trees` finds
  it behind the code of the SPL image.
- Audit the control tree **after** `mkimage -K` has written the keys into it.
- U-Boot changes the tree for Linux before the start: it replaces `/chosen/bootargs` if its variable `bootargs` is set.
  For the final state, audit a copy of `/sys/firmware/fdt` from the running device too. There, seeds are normal, and
  Linux may have cleared them.

## Which package answers which question

| Question | Package |
|---|---|
| Does U-Boot have keys, and does it insist on them? Kernel arguments and devices in a tree? | this one |
| What does a FIT image contain, what is signed, do its signatures fit the keys of the control tree? | `embedded-sec-fit-image-inspect` |
| What do the environment variables open: `bootcmd`, `bootdelay`, `verify`, `bootargs`? | `embedded-sec-uboot-env-audit` |

`/config/bootdelay` replaces the variable `bootdelay`. Pass `Report::boot_delay()` to
`Context::with_device_tree_bootdelay` of the environment audit. The packages do not depend on each other. The same
fact has the same severity in all three.

## Findings

Severities are the judgement of this project, not of a standard. "Stage" means Medium in production, Low if the stage
is not stated, Info in development. There is one finding for each kind and subject, with a count and the first place.

| Code | Meaning | Severity |
|---|---|---|
| DTA-001 | Input shorter than the device tree says | Medium |
| DTA-002 | Structure block damaged, the rest was not read | High |
| DTA-003 | Data after the end of the structure | Low |
| DTA-004 | Property after a subnode, invisible to U-Boot and Linux | High |
| DTA-005 | Structure block and strings block overlap | Medium |
| DTA-006 | Node that is judged exists more than once | High |
| DTA-007 | Property that is judged occurs more than once in a node | High |
| DTA-008 | Property malformed, or only partly used | Medium |
| DTA-009 | Analysis stopped at its work budget | High |
| DTA-010 | Content for the other purpose, not judged | Info |
| DTA-011 | No public key | High |
| DTA-012 | No key is required | High |
| DTA-013 | Keys are required for images, not for configurations | High |
| DTA-014 | Value of `required` that U-Boot ignores | High |
| DTA-015 | Key that is not required, next to one that is | Info |
| DTA-016 | One of several required keys is enough | Low |
| DTA-017 | `required-mode` not known to U-Boot | Low |
| DTA-018 | Key incomplete, contradictory or of unknown algorithm | Medium |
| DTA-019 | Key with a weak hash (MD5, SHA-1, CRC) or an RSA modulus below 2048 bits | Medium |
| DTA-020 | Key required; build and protection of this tree not visible | Info |
| DTA-021 | Pre-load signature is mandatory | Info |
| DTA-022 | Pre-load signature is not mandatory | Medium |
| DTA-023 | Console can stop the boot (`bootdelay` 0 or more) | Medium; with key string Low, without High; development Info |
| DTA-024 | Boot stops at the prompt (`bootdelay` -1 or empty `bootcmd`) | High; development Info |
| DTA-025 | `bootdelay` has no documented meaning | Medium |
| DTA-026 | `bootdelay` is decided by the environment or the build | Info |
| DTA-027 | `bootcmd` in the tree, its content is not judged | Info |
| DTA-028 | `bootsecure`: one command without shell and key check | Info |
| DTA-029 | `bootsecure` with a command from the environment | Medium |
| DTA-030 | U-Boot loads its stored environment | Info |
| DTA-031 | `kaslr-seed` or `rng-seed` stored | Medium; `kaslr-seed` of zeros Info |
| DTA-032 | No kernel arguments in this tree | Low |
| DTA-033 | Kernel arguments of 1024 bytes or more | Low |
| DTA-034 | Kernel argument looks like a secret | High |
| DTA-035 | Kernel starts a shell | High |
| DTA-036 | Kernel starts another init program | Low |
| DTA-037 | Rescue mode or shell | High |
| DTA-038 | Root file system writable, no integrity check visible | Medium |
| DTA-039 | No integrity check of the root file system visible | Low |
| DTA-040 | Root file system from the network | High |
| DTA-041 | Kernel protection switched off or weakened, or dm-verity weakened | Medium; access control and integrity High; if a part of the protection stays, Low; `sysctl.*=` Low to High |
| DTA-042 | Kernel debugger | High; development Info |
| DTA-043 | Kernel console | Stage |
| DTA-044 | Kernel prints more than usual | Info |
| DTA-045 | Kernel parameter not judged | Info |
| DTA-046 | Kernel console from `stdout-path` | Stage |
| DTA-047 | CoreSight, JTAG or trace node, or the debug communications channel, enabled | Stage |
| DTA-048 | Serial port enabled | Info |
| DTA-049 | `status` value that the specification does not define | Low |
| DTA-050 | Reserved memory regions overlap | Medium |
| DTA-051 | Reserved memory that Linux may not reserve | Medium |
| DTA-052 | Interface to secure firmware (OP-TEE, PSCI, SCMI, Qualcomm SCM, Stratix 10) | Info |
| DTA-053 | Kernel arguments, but no console named: Linux takes the first one that registers | Stage |
| DTA-054 | SysRq key enabled | Every function, dumps or signals Medium; only sync, read-only and restart Info; others Low; development Info |
| DTA-055 | Value of a kernel parameter has no documented meaning, such as `selinux=no` | Medium |
| DTA-056 | A quote in the kernel arguments is never closed: the kernel takes the rest as one argument | Medium |

Kernel arguments, the boot command and seeds are never printed. `Property::value` returns raw bytes, so take care there.

## How the tree is read

- The first node and the first property of a name count, as in libfdt. A name without `@` also finds a node with a unit
  address: `signature@0` in front of `signature` hides the keys. Both cases give a finding (`DTA-006`, `DTA-007`).
- Versions 16 and 17. Reading stops at the first defect of the structure block.
- A device without `status` is enabled. Nodes below a disabled node count as disabled.
- `Enforcement` is `Unknown` for a damaged tree, and if the keys are ambiguous. A `required` without NUL is ambiguous:
  U-Boot reads on into the bytes behind it, which are often zeros.
- `/config` with a unit address (`config@0`) is judged, but `DTA-026` and `DTA-030` say that U-Boot may not find it: with
  `CONFIG_OF_LIVE` it looks for the exact name.
- `bootargs` without NUL loses its last byte, as in Linux.

## What depends on the version

- `CONFIG_FIT_REQUIRE_CONFIG_SIGS` (seen in U-Boot v2027.01-rc5, off by default) makes U-Boot insist on a signature even
  without a required key. `DTA-011` and `DTA-012` do not know about it.
- `required-mode` exists since U-Boot v2021.01. v2020.10 asks for all required keys.
- `DTA-051` follows Linux v7.3, which reserves only the first entry of `reg`. Older kernels may reserve all.
- A `status` without NUL: the Linux version read ignores the device. Here it counts as enabled, with `DTA-008`.

## Limitations

- **Left out:** the memory reservation block, `memory` nodes, overlays, `/config/silent-console`, the other settings of
  `/config`, `/bootstd` and `/options` of U-Boot, the capsule key of UEFI in `/signature`, `/aliases`, Android's own kernel
  parameters, checks against bindings.
- An overlay file (`.dtbo`) can be read, but the arguments and consoles that it sets are not judged. Audit the merged tree.
- With `CONFIG_ENV_IMPORT_FDT`, U-Boot sets environment variables from a node of the control tree that the variable
  `env_fdt_path` names. This crate does not look for such a node.
- The content of `bootcmd` is not judged. The environment audit judges commands.
- Key numbers, their length and the ECDSA curve are not checked, nor whether the build knows the algorithm.
  Two key nodes with the same name give no finding.
- U-Boot uses keys whatever their `status` says, so `status` in key nodes is not looked at.
- `CONFIG_CMDLINE` of the kernel can replace or extend `bootargs`. The tree does not show it.
- Kernel parameters come from a table. A parameter that is not in it gives no finding.
- After `--` the kernel reads nothing, but other programs do. Judged there: words for init, `systemd.*`, `rd.*`, `init`,
  `break`, `root`, `nfsroot`, `rw`, and secrets. `roothash=` there is not seen as an integrity check.
- If a parameter stands there twice, both are judged, although for the kernel the last one often counts. Only `rw` and
  `ro` are taken together.
- Of `sysctl.*=`, only `kernel.sysrq`, `kernel.randomize_va_space`, `kernel.unprivileged_bpf_disabled`,
  `fs.suid_dumpable`, `fs.protected_symlinks` and `fs.protected_hardlinks` are judged. All others give `DTA-045`, even
  if the value is weak. These settings take effect before init starts, so files of the running system can change them
  again; `embedded-sec-sysctl-config-audit` looks at those files. `sysrq_always_enabled` overrides `kernel.sysrq`.
- `clearcpuid=` (it can switch off a protection of the CPU, such as `smap`) and `dm_verity.keyring_unsealed=1` (user
  space can add keys until it closes the keyring) give `DTA-045`, because their effect depends on more than the argument.
  So do `bpf.keyring_unsealed` and `initcall_blacklist=`, and `module.sig_enforce=0` and `dm_verity.require_signatures=0`,
  which bring back the default but cannot undo a stricter build.
- The version and the architecture of the kernel are not known here. `slab_debug` is reported because newer kernels then
  print addresses; `checkreqprot=1` has no effect on newer ones; `=disable` means off only since 7.0. The design notes list what each parameter means.
- `DTA-033` begins at 1024 bytes. The kernel documentation says that the limit is between 256 and 4096 characters,
  depending on the architecture. Check the value for yours.
- The text behind a quote that is never closed (`DTA-056`) is judged as one argument, as the kernel does.
- Secrets are found by names, by a password in a URL and by the end of a PEM line. Other secrets are not seen.
- Debug nodes are found by known names in `compatible`. A vendor's own debug hardware, and the debug module of RISC-V,
  are not known. Fuses and debug authentication decide about access from outside, not the tree.
- `DTA-048` finds ports by the words `serial` and `uart`. `stdout-path` is not followed to its node.
- Reserved memory: a missing `no-map` is not reported. Addresses and sizes of one or two cells. Overlaps are found
  for the first entry of each region.
- `find_trees` does not find trees in compressed or encrypted data.

## Resource use (estimates, not measurements)

- No heap, no recursion. `Report` takes about 4.7 KiB on 64-bit and 3.4 KiB on 32-bit targets (counted by hand). `audit`
  builds it on the stack and may need room for two copies.
- Time: one pass over the tree, plus at most `Context::max_work` units (4,000,000 by default). A unit is about one
  token or 16 bytes. An audit takes about 60 walks at most, so the default is enough for trees of about 60,000 tokens.
  If the budget runs out there is `DTA-009`.
- The tree must be one `&[u8]`.

## Reused crates vs. new code

- Reused: none at runtime. The tree reader and the table of kernel parameters are adapted from the two sibling
  packages above.
- New: the audit. `dtoolkit` 0.6.0 and `device_tree_blob` 0.2.0 are good parsers, but need Rust 1.88 and refuse damaged or
  unusual trees, which this crate has to report. `kawal` 0.3.0 checks some debug arguments and reserved memory on a
  host with the help of `dtc`. No crate was found that judges a U-Boot control tree. See
  `../../specifications/device-tree-audit.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
