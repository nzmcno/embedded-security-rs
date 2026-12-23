# embedded-sec-sysctl-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks `/etc/sysctl.conf` and the `sysctl.d` files of your own Linux gateway or device image before you release it. For a table of 43 settings it works out from the text which line counts if a setting occurs more than once, how the values for `all`, `default` and an interface combine, and which kernel and network settings weaken the device. It also reports lines that look like protection and have no effect. You supply the content of the files as bytes. The crate opens no files, reads no running system and changes nothing.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_sysctl_config_audit::{
    audit_sysctl, ConfigFile, DeviceRole, Place, Severity, Tool,
};

let files = [
    ConfigFile::new(Place::UsrLib, b"10-gateway.conf", b"net.ipv4.ip_forward = 1\n"),
    ConfigFile::new(Place::Etc, b"90-local.conf", b"kernel.sysrq = 1\n"),
];
let report = audit_sysctl::<64>(&files, Tool::SystemdSysctl, DeviceRole::Router);
for finding in report.iter() {
    println!("{finding}");
}
assert_eq!(report.highest_severity(), Some(Severity::Medium));
```

What you state, because the files do not say it:

- **`Tool`**: the program that applies the files at start. `ProcpsLoad` and `BusyBoxLoad` (`sysctl -p`) read the files in the order in which you supply them. `ProcpsSystem` (`sysctl --system`) and `SystemdSysctl` get their order from place and name; supply all files of all directories, in any order. With `Unknown`, all values are judged and an order that matters is a finding.
- **`Place` and name** of each file. `ConfigFile::plain` is for tools that load named files. Supply a link to `/dev/null` as an empty file, and a link such as `/etc/sysctl.d/99-sysctl.conf` as a file of its own directory with the content it leads to.
- **`DeviceRole`**: a router forwards packets on purpose. `Unknown` is judged like the worse of the two for each setting.

`Finding::file` is the index in your slice, counted from 0; `line` counts from 1. `Report<N>` stores the first `N` findings. Look at `dropped()`. `highest_severity()` and `count()` include dropped ones. `visit_findings` passes on all findings without storing them.

**A setting that is not in the files is unknown**, neither safe nor weak: defaults depend on kernel version, configuration and distribution, and this crate assumes none. The settings are counted once in `SCA-MISSING` and listed by `Report::missing()`.

## No text in findings

A finding has a kind, a severity, a setting from this crate's own table, a file index and a line number. Names of interfaces, paths, values and file names never appear. `Debug` of a `ConfigFile` shows lengths.

## Which line counts

| Tool | Files read | Order | Same setting twice |
|---|---|---|---|
| `ProcpsSystem` | `*.conf` in `sysctl.d` below `/etc`, `/run`, `/usr/local/lib`, `/usr/lib`, `/lib`, then `/etc/sysctl.conf` | file name, over all directories | the last line counts |
| `SystemdSysctl` | the same without `/lib` and **without `/etc/sysctl.conf`** | file name, over all directories | the last line counts; an explicit name goes before a pattern |
| `ProcpsLoad` | the files you supply | as supplied | the last line counts |
| `BusyBoxLoad` | the files you supply | as supplied | not documented: all are judged |

For the two that read directories, a file replaces files of the same name in lower directories completely.

## How `all`, `default` and an interface combine

The rules are those of the kernel documentation (`networking/ip-sysctl`, 7.4.0). "Own" is the value of the interface; a new interface gets it from `default`.

| Setting | Rule |
|---|---|
| IPv4 `rp_filter`, `arp_ignore`, `arp_announce` | the higher one of `all` and own |
| IPv4 `log_martians`, `secure_redirects`, `send_redirects` | on if one of the two is on |
| IPv4 `accept_redirects` | with forwarding: on if both are on. Without: on if one is on |
| IPv4 `accept_source_route` | on if both are on |
| IPv6 `forwarding` | `all` switches it for all interfaces |
| IPv4 `forwarding`, `route_localnet`; IPv6 `accept_redirects`, `accept_ra`, `accept_source_route`, `force_forwarding` | **not documented.** A weak value is reported wherever it stands; a good one for `all` alone settles nothing |

## Findings

Severities are this crate's own judgement. Sources are in [`specifications/sysctl-config-audit.md`](../../specifications/sysctl-config-audit.md).

### Values: `SCA-WEAK`, and `SCA-NOTE` for Info

| Setting | Finding |
|---|---|
| `ip_forward`, `forwarding`, `force_forwarding` | 1: Medium, unless the device is a router. For a router, 0 is a note (except `force_forwarding`) |
| `rp_filter` | 0: Medium (host: Low). 2: note, loose mode |
| `accept_redirects` | 1: Medium. IPv6 with forwarding: note, they are ignored |
| `secure_redirects` | Nothing if redirects are switched off. Otherwise 0: Low; 1: note, because `shared_media` overrides it and is on by default |
| `send_redirects` | 1: Low (host: nothing) |
| `accept_source_route` | IPv4 1: Medium. IPv6: nothing |
| `log_martians` | 0: note |
| `accept_ra` | 2: Medium (host: Low). 1: Low (host: nothing; with IPv6 forwarding: note, they are ignored) |
| `arp_ignore`, `arp_announce` | `arp_ignore` 0: Low (host: note); 3 and 8: note. `arp_announce` 0: note |
| `route_localnet` | 1: Medium |
| `tcp_syncookies` | 0: Medium. 2: Low |
| `icmp_echo_ignore_broadcasts` | 0: Medium |
| `bridge-nf-call-iptables`, `-ip6tables`, `-arptables` | 0: Low (host: note), bridged packets pass the firewall rules by |
| `randomize_va_space` | 0: Medium. 1: Low |
| `kptr_restrict`, `dmesg_restrict` | 0: Low |
| `perf_event_paranoid` | below 0: Medium. 0 and 1: Low |
| `mmap_min_addr` | below 4096: Medium (own limit) |
| `protected_symlinks`, `protected_hardlinks` | 0: Medium |
| `protected_fifos`, `protected_regular` | 0: Low |
| `suid_dumpable` | 1: High. 2: Low |
| `core_pattern` | program or socket (`@`) in a directory that every user can write: High. Other program or socket: Low. File in such a directory: Low. Other file: note |
| `sysrq` | 1 (every function), or a mask with 8 or 64 (dumps, signals): Medium. Mask of only 16, 32 and 128 (sync, read-only, restart; together 176): note. Other mask: Low |
| `yama.ptrace_scope` | 0: Low |
| `unprivileged_bpf_disabled` | 0: Medium |
| `bpf_jit_harden` | 0: Low |
| `unprivileged_userns_clone` | 1: Low. 0: `SCA-DISTRIBUTION` |
| `kexec_load_disabled` | 0: Low |
| `modules_disabled` | 0 and 1: note |
| `modprobe`, `hotplug` | in a directory that every user can write: High. Unusual path: Low. `mdev`: note |
| `panic`, `panic_on_oops` | 0: note. With `panic` 0 the kernel stops and stays there until a watchdog or a person restarts it |

### Lines that may not do what they seem to do

| Code | Severity | Meaning |
|---|---|---|
| `SCA-VALUE` | that of the worst value, at least Low; empty path: Low | The value is unclear: empty, no number, several numbers, quotation marks, a comment behind it, not a documented value |
| `SCA-HEX` | Low | Hexadecimal, documented for `sysrq` only. Judged all the same |
| `SCA-NAME-WRONG` | Medium | Nearly the name of a setting: letter case, wrong place (`kernel.suid_dumpable`), wrong separator or one letter off |
| `SCA-NAME` | Medium | Unusual character, empty part, or `/` at the start |
| `SCA-INTERFACE-NAME` | Medium | `eth0.100` in a name with dots. Write `net.ipv4.conf.eth0/100.rp_filter` or `net/ipv4/conf/eth0.100/rp_filter` |
| `SCA-NO-EQUALS` | Medium | No `=` in the line |
| `SCA-OVERRIDDEN`, `SCA-LATCHED` | Low | A later line sets another value; an earlier value cannot be taken back until the next start |
| `SCA-ORDER` | Medium | Different values, and which one counts is not known. Also an exclusion (`-name`) behind a line that sets the same name |
| `SCA-NO-EFFECT` | that of `all`, or Info | The value for an interface does not matter, because the one for `all` decides |
| `SCA-DEFAULT-ONLY` | Low or Info | Interfaces that exist when the file is applied are not covered |
| `SCA-NOT-SETTLED` | Low or Info | The lines do not settle the value for every interface |
| `SCA-INTERFACE` | Low | Line for a named interface that may not exist yet. Not for systemd, which applies such lines when the interface appears |
| `SCA-DASH` | Low | A dash in front of the name hides a failure |
| `SCA-RESET` | Medium for procps, else Low | `ip_forward` is changed after interface settings, and by the kernel documentation this resets configuration parameters. Put it first, and only once |
| `SCA-MODULE` | Info | The setting exists only while the bridge filter module is loaded |
| `SCA-DISTRIBUTION` | Low | Only some distributions have this setting. On other kernels the line does nothing |
| `SCA-PATTERN` | Medium | Pattern that was not evaluated |
| `SCA-PATTERN-VERSION` | Medium | Patterns need procps 4.0.0, exclusions 4.0.5; for BusyBox they are not documented |
| `SCA-EXCLUDED` | Info | The setting is excluded from patterns |
| `SCA-SEPARATOR` | Low | `/` in a name; not documented for BusyBox |

### Files

| Code | Severity | Meaning |
|---|---|---|
| `SCA-NO-FILES` | High | You supplied no file |
| `SCA-LIMIT` | High | More than 32 files, 65,536 bytes or 256 lines for settings of the table. **No setting was judged** |
| `SCA-TOOL` | Low | The tool is not stated |
| `SCA-NOT-READ` | Medium | The tool does not read this file, such as `/etc/sysctl.conf` with systemd |
| `SCA-REPLACED` | Info | A file of the same name replaces this one |
| `SCA-UTF16`, `SCA-NUL` | High | File or line not evaluated |
| `SCA-BOM`, `SCA-CR`, `SCA-CHARACTER` | Medium | Byte order mark, carriage return, control or direction character; first one of a file |
| `SCA-OTHER` | Info | Number of lines with settings that are not in the table |
| `SCA-MISSING` | Info | Number of settings without a line |

## What to do about it

Test every change on a device that you can still reach if the network fails.

1. **Put `ip_forward` first** and set it only once, also `net.ipv4.conf.all.forwarding` if you use it, then the settings for `all` and `default`.
2. **Interfaces that exist already.** `default` does not reach them. If the rule makes `all` sufficient, set `all`. Otherwise add a line for each interface, or with systemd the pattern `net.ipv4.conf.*`. `SCA-DEFAULT-ONLY` stays if you use named lines, because this crate does not know all interfaces. Compare with `sysctl -a` on the device.
3. **`rp_filter = 1` drops wanted packets** if answers take another way than questions, for example with two uplinks or some VPN setups. Then use 2 on these interfaces. `all` must not be higher than what you want on an interface, since the higher value counts.
4. **`accept_ra` on a gateway.** If the uplink gets its IPv6 route from router advertisements, the gateway needs 2 on this interface, or loses IPv6. Set it only there, not for `all`. The finding stays and is then expected.
5. **`modules_disabled = 1` and `kexec_load_disabled = 1` hold until the next start.** All drivers must be loaded before, also those for USB and network. `sysctl` files are often applied early, so this line can cut a device off. A crash kernel must be loaded before the second one.
6. **`panic` and `panic_on_oops`** decide whether a device restarts by itself after a kernel error. With `panic = 0` it waits for a watchdog. A restart can also become an endless loop, so test both.
7. **`sysrq`**: 0 is the safe value for a device in the field. With a serial console, everybody who can send a break there can use it. It limits only the key: root can always use `/proc/sysrq-trigger`.
8. **Do not rely on the files alone.** Look at the running device.

## Limitations

- **Only these files.** Scripts that write to `/proc/sys` or call `sysctl -w`, `sysctl.*=` on the kernel command line, the credential `sysctl.extra` of systemd, network daemons that set `accept_ra` or forwarding, and container tools are not seen.
- **No source code of the kernel, procps, BusyBox or systemd was read**, because of its licence. The rules come from their documentation. Where it is silent, this crate says so with a finding or reports the weak reading.
- Assumed, not documented in these words: procps writes line by line; file names are compared byte by byte; numbers of more than 32 bits are refused, except for `mmap_min_addr`.
- **procps before 3.3.17** put `/run/sysctl.d` before `/etc/sysctl.d`, and its manual page does not say that files are sorted over all directories. `ProcpsSystem` follows the newer versions.
- A file name that begins with a dot, such as `.x.conf`, is taken as read. The manual pages write `*.conf`, which can be understood either way.
- `SCA-RESET` looks at `ip_forward` only. The documentation does not say whether `net.ipv4.conf.all.forwarding` has the same effect. It assumes that forwarding is off before the files are applied.
- IPv6 `all.forwarding = 0` also resets `force_forwarding`. This crate reports `force_forwarding = 1` all the same.
- **BusyBox documents only that `sysctl -p FILE` loads settings.** Comments, separators, dashes and patterns are read like in procps.
- systemd: files given as arguments and `--prefix` are not covered. Which of two patterns counts for one interface is not documented; the later one is taken.
- The rule for IPv6 `all` is not documented well. Findings about it are careful, not exact.
- `shared_media`, which overrides `secure_redirects`, is not in the table. With `accept_redirects` off, both do not matter.
- `suid_dumpable = 2` works only with a pipe or an absolute path in `core_pattern`. This is not compared.
- Whether a setting exists in your kernel is not known. `yama.ptrace_scope` needs the Yama module, `hotplug` and `bridge-nf-*` need kernel options.
- Names that are wrong by more than one letter, two swapped letters included, are only counted in `SCA-OTHER`. So is any wrong letter in a last part of less than 8 letters, such as `sysrq`. So are many settings worth a look, such as `io_uring_disabled`, `icmp_echo_ignore_all`, `disable_ipv6` and `shared_media`.
- IPv6 has its own firewall and its own settings. A clean result for IPv4 says nothing about it.

The kernel configuration, kernel arguments and services have their own crates: [`kernel-config-audit`](../embedded-sec-kernel-config-audit), [`uboot-env-audit`](../embedded-sec-uboot-env-audit), [`systemd-unit-audit`](../embedded-sec-systemd-unit-audit) and [`init-service-audit`](../embedded-sec-init-service-audit). `sysrq` and `randomize_va_space` have the same severity here as the matching kernel arguments in `uboot-env-audit`.

## Resource estimates (not measured)

No heap. On a 32-bit target the table of lines takes about 9 KiB (256 lines of about 36 bytes) and `Report<64>` about 1.3 KiB (64 findings of about 20 bytes). Allow about 20 KiB of stack, because the compiler may copy the table. Work grows with the length of the files, and with the square of the number of lines for settings of the table (at most 256).

## Reused and new

No runtime dependencies. New: the reading of the files, the rules, the findings. Compared with `hardhat-core`, `toride-harden`, `kpm`, `systeroid-core`, `bulwark-core`, `reforge-sysctl-key` and others; see the specification. For a running Linux PC or server, a tool that reads `/proc/sys` is the better choice.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
