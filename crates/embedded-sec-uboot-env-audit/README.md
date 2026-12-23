# embedded-sec-uboot-env-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Hardening check for the U-Boot environment of **your own** device. The environment is a stored list of
`name=value` settings that U-Boot reads at run time. It decides whether the console can stop the boot, where
the kernel comes from, whether images are checked, and which arguments the kernel gets.

Input is the raw block from your flash image, or the text that `printenv` or `fw_printenv` prints. Output is
a list of findings with stable codes. The crate does not run commands, does not write environments and does
not show values.

Read this before using the results:

1. **No finding does not mean safe.** The environment is one part of the boot configuration. See "What no
   environment can show".
2. **"Not judged" is a result.** `Report::is_incomplete()` is true if a part could not be judged. Look at
   these findings before the others.
3. **The CRC shows damage, not tampering.** Whoever can write the block can compute a fitting CRC.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| Dependencies | none |
| Cargo features | none |
| MSRV | 1.81 (edition 2021) |

## Example

```rust,ignore
use embedded_sec_uboot_env_audit::{
    audit_image, audit_text, inspect_image, Context, DeviceStage, Layout, LinuxAccess,
};

// Facts that the environment cannot show. Leave out what you did not check.
let context = Context::new()
    .with_stage(DeviceStage::Production)
    .with_linux_access(LinuxAccess::ReadWrite);

// Printed text.
let report = audit_text(listing, &context);
for finding in report.findings().iter() {
    println!("{finding}");
}

// Two raw copies. Size and redundancy come from the U-Boot configuration.
let layout = Layout::new().with_size(0x4000).with_redundant(true);
let image = inspect_image(first_copy, Some(second_copy), &layout)?;
let report = audit_image(&image, &context);
```

See `examples/audit_environment.rs`.

## Input

**Raw block.** Each slice must begin at the start of a copy; the crate does not search a flash dump. State the
layout if you know it (`CONFIG_ENV_SIZE`, `CONFIG_ENV_REDUNDANT`, or `/etc/fw_env.config`). If you do not state
the size, every multiple of 256 bytes and the whole input are tried. If nothing fits then, damage and a wrong
assumption look the same, and the crate says so.

| First copy | Second copy | Audited |
|---|---|---|
| valid | valid | the newer one by its flag byte; both if the flags do not decide |
| valid | broken or erased | the valid one, and the other way round |
| broken or erased | broken or erased | none: U-Boot uses its compiled-in environment |
| valid | missing or not verifiable | the valid one, with a note that the other may be in use |

**Text.** Use `printenv -a` at the U-Boot prompt: without `-a` it hides names that begin with a dot. A line
begins a variable if it starts with a plausible name and `=`. Other lines continue the value before them. That
is a guess, and such values get a finding. Where you can, prefer the raw block.

## Context

`Context` takes the facts below. What is not stated never counts as safe.

| Fact | Effect if stated |
|---|---|
| Stage: development or production | Severity of console, kernel debugger, SysRq and network settings. A debugger is Info in development, else High |
| Access from Linux | Whether the running system can change the boot configuration. State `ReadOnly` only if hardware or the kernel enforces it |
| Keyed autoboot | Whether any key stops the boot |
| Boot delay in the device tree | Replaces `bootdelay` |
| Legacy images accepted | Severity of `bootm` without a FIT configuration |
| Signature required | Loads from network, USB and serial become Medium instead of High. `verify=n` skips the check even then, and `UEA-033` stays High |
| Writeable list enforced | A note that some findings may not apply |
| Stored environment used | `false` gives a finding: the audit says nothing about the real boot |

## Findings

The full table with conditions is in `../../specifications/uboot-env-audit.md`. Severities are this crate's own.

| Codes | Subject |
|---|---|
| UEA-001 to 011 | CRC, layout, choice between two copies |
| UEA-012 to 021 | Damaged or doubtful entries, duplicate names, unread text |
| UEA-022 to 026 | Context, access lists |
| UEA-027 to 032 | `bootdelay`, strings that stop the boot |
| UEA-033 to 041 | Image checks, unsigned formats, menus |
| UEA-042 to 056 | Boot from network, USB, serial line; device modes; scripts; changed or missing boot commands |
| UEA-057 to 061 | Consoles, network settings, stored secrets |
| UEA-062 to 074, 079 to 082 | Kernel arguments. SysRq is `UEA-081`, a debugger `UEA-070`, a quote that is never closed `UEA-082` |
| UEA-075 to 078 | Parts that were not judged, cycles, limits, values with backslashes |

Findings from boot commands say how the command is reached: `direct`, `fallback` (a boot command comes before
it), `conditional` or `possible`. Conditions are never evaluated.

## What is shown

Names of variables, lengths, counts, the flag byte (in `EnvCopy`), names from the crate's own tables, and **one
value: the number in `bootdelay`**. In text, the lines of a multi-line value are an exception: the part before a `=`
in such a line can be shown as a name. A name is withheld if it may be the end of a Base64 value. A secret that somebody
stored as the *name* of a variable would be shown.

## What no environment can show

- The compiled-in environment and build options. A variable that is missing here has a compiled-in value or
  none; the crate cannot tell.
- Whether U-Boot reads the block at all (`CONFIG_ENV_IS_NOWHERE`), and which variables it accepts.
- Compiled-in access lists for variables.
- Whether a signature key is marked as required.
- What scripts, `extlinux.conf`, imported files and boot menus do, and kernel arguments from the device tree
  or the kernel configuration.
- What happens when every boot command fails. U-Boot 2025.10 then stays at its prompt, whatever `bootdelay`
  says, unless it is built with `CONFIG_BOOTSTD_PROG`. Check this on your device.
- Whether Ctrl-C works while boot commands run. In that version only keyed autoboot can switch it off, so
  `bootdelay=-2` alone does not close the console.

## Limitations

Boot commands:

- Only commands that `preboot`, `bootcmd`, `altbootcmd`, `failbootcmd`, `menucmd`, `button_cmd_N`, `bootmenu_N`,
  `localcmd`, `fastboot_bootcmd` or `fdt_fixup` reach are judged. A variable with network commands that nothing
  runs gives no finding. Board code can run other variables.
- The crate splits commands; it is not a shell. U-Boot has two shells that treat quotes, `#` and references
  differently. The crate follows the larger one (hush). In the simple shell, double quotes do not protect `;`, and
  `#` starts no comment. What only the simple shell would run can be missed. Behind a `#` only known commands
  count.
- A variable that a script sets after running it takes effect in the next round or, if stored, in the next boot.
  This is not followed, except for `bootcmd` and the other variables above.
- `run name_${x}` follows every variable that begins with `name_`.
- Values that commands store by themselves (`part uuid`, `fdt get value`, `hash`) are not tracked. A stored
  variable that such a command overwrites is judged by its stored value.
- A name built from a variable (`setenv ${x} ...`), an interface from a variable (`load ${devtype} ...`) and
  vendor commands are reported as unresolved.
- Load interfaces other than `usb` and `mmc` give no finding, nor do raw reads such as `mmc read` or `sf read`.
- `dhcp` counts as a network boot even if `autoload` is off.
- Commands that write flash, memory or fuses (`mw`, `nand write`, `fuse`) are known but not judged.
- `env select` is not judged.

Kernel arguments:

- Only parameters in the table in `src/kernel.rs` are judged. Unknown parameters give no finding. Android
  parameters are not covered.
- After `--` the kernel reads nothing, but other programs do. Judged there: words for init, `systemd.*`, `rd.*`, `init`,
  `break`, `root`, `nfsroot`, `rw`, and names that look like a secret. `roothash=` there is not seen as an integrity check.
- If a parameter stands there twice, both are judged, although for the kernel the last one often counts. Only `rw` and
  `ro` are taken together.
- Of `sysctl.*=`, only `kernel.sysrq`, `kernel.randomize_va_space`, `kernel.unprivileged_bpf_disabled`,
  `fs.suid_dumpable`, `fs.protected_symlinks` and `fs.protected_hardlinks` are judged. All others give `UEA-073`, even
  if the value is weak. These settings take effect before init starts, so files of the running system can change them
  again; `embedded-sec-sysctl-config-audit` looks at those files. `sysrq_always_enabled` overrides `kernel.sysrq`.
- `clearcpuid=` (it can switch off a protection of the CPU, such as `smap`) and `dm_verity.keyring_unsealed=1` (user
  space can add keys until it closes the keyring) give `UEA-073`, because their effect depends on more than the argument.
  So do `bpf.keyring_unsealed` and `initcall_blacklist=`, and `module.sig_enforce=0` and `dm_verity.require_signatures=0`,
  which bring back the default but cannot undo a stricter build.
- The version and the architecture of the kernel are not known here. `slab_debug` is reported because newer kernels then
  print addresses; `checkreqprot=1` has no effect on newer ones; `=disable` means off only since 7.0. The design notes list what each parameter means.
- A value put together from text and a variable (`root=/dev/${x}`) is unresolved, not computed.
- An integrity check that is set up in another variable, in the initramfs or in the kernel is not seen, so
  `UEA-066` and `UEA-067` can be wrong.
- Quotes inside a `setenv` are dropped. A device mapper table for dm-verity then falls apart into words: it is not
  seen as an integrity check, and a `1` in it is reported as a rescue mode (`UEA-065`). Weak options in it are still
  found. A stored list keeps its quotes and does not have this problem.
- `UEA-079` looks at each `bootargs` by itself. If a later `setenv` adds `console=`, the first list is still reported.
  It does not know `stdout-path` in the device tree.
- `UEA-080` begins at 1024 bytes, counted before U-Boot replaces the references and with one blank for each word.
  Repeated blanks are not counted, so a list with many of them can be longer than it seems. The kernel documentation says that
  the limit is between 256 and 4096 characters, depending on the architecture. Check the value for yours.
- A quote that is never closed gives `UEA-082` only in the stored `bootargs`, not in a script or in a variable that holds a
  part of the list. The text behind it is judged as one argument, as the kernel does.

Settings:

- Secrets are recognised by name, by a PEM header or by a URL with a password. A secret under a harmless name
  is not found, and a harmless value under a name such as `key` is reported.
- If a name occurs twice, every occurrence is judged. U-Boot 2025.10 uses the last one, and the first one before
  relocation.
- Values are judged as written. U-Boot removes one level of backslashes when it loads the environment, so a value
  with a backslash gets `UEA-078`. Compare it with `printenv name` on the device.
- `bootdelay=3s` is reported as unclear. U-Boot reads the leading number.

Before you change a setting because of a finding: a device with `bootdelay=-2`, or with a boot command that
does not work, may only be recoverable by writing its flash directly. The same holds for `verify=y` if the images
on the device do not pass the check. Try the change on a development unit first. First make sure that the images
verify and boot, and that you have a tested way to recover. Close the console last.

## Resource use (estimates, not measurements)

- `Report`: about 3.6 KiB on a 64-bit host, about half on 32 bit. No heap.
- Stack: 2.3 KiB of tables on a 64-bit host, plus call frames. At the deepest nesting of `run` perhaps 15 KiB.
- Limits: 64 findings, 8 levels of `run`, 48 followed variables, 32 variables set by scripts, 512 lookups, 512
  variables in the duplicate check, 4 levels and 4096 words of kernel arguments. Each limit gives a finding
  when it is reached. If the list of findings is full, severe findings replace less severe ones and
  `FindingList::dropped` counts the lost ones.
- A lookup reads the whole environment, so large environments are slow on a microcontroller. The CRC is
  computed bit by bit.

## Reused crates vs. new code

All code is new. `fw_env` 0.1.0 reads a single copy and needs std; `libubootenv` binds a C library; neither
gives findings. See the specification for the comparison.

## License

Licensed under either of MIT or Apache-2.0 at your option.
