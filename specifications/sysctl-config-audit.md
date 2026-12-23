# Specification: embedded-sec-sysctl-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED (author agent-71, independent reviewer-73) |
| Validation | NOT_RUN |
| Owner | agent-71 |

## Problem

The image of a Linux gateway sets kernel parameters in `/etc/sysctl.conf` and in `sysctl.d` directories. It
is hard to see from the files what the device will do: the tools read different files in different orders, a
later line replaces an earlier one, and for network settings the values for `all`, `default` and an interface
combine by a different rule for each setting. This package reads the text of the files, supplied by the
developer of the image, and returns typed findings with file index and line number.

## Non-goals

- Reading a running system, a file system or `/proc/sys`; setting anything.
- The kernel configuration (`kernel-config-audit`), units of systemd (`systemd-unit-audit`), kernel arguments
  (`uboot-env-audit`, `device-tree-audit`), firewall rules.
- Defaults of the kernel. They depend on version, configuration and distribution. A setting that is not in the
  text is unknown.
- Settings outside the table below. They are counted, not judged.
- Scripts that write to `/proc/sys` or call `sysctl -w`, `sysctl.*=` on the kernel command line, and the
  systemd credential `sysctl.extra`.
- Any description of how to use a weak setting against a device.

## Evidence of gap

Checked 2026-12-23. crates.io API queries: `sysctl`, `sysctl.conf`, `sysctl audit`, `sysctl hardening`,
`kernel hardening`, `sysctl parser`, `linux hardening audit`, `sysctl.d`. Negative search results are not proof
of absence. Licences are those that crates.io shows. Unless noted, only the crates.io description and README
were read, no source.

| Crate | Version | License | What it does | Missing |
|---|---|---|---|---|
| [`hardhat-core`](https://crates.io/crates/hardhat-core) | 0.1.0 | GPL-3.0-only | Compares kernel configuration, command line and values of `/proc/sys` or a dump with the recommendations of kernel-hardening-checker (README) | Licence. Works on a dump of values, not on the files that set them; no order, no rule for `all` and `default`, no device role seen in the README |
| [`toride-harden`](https://crates.io/crates/toride-harden) | 0.1.0 | MIT | Sets parameters on a running system by profiles | Changes a system; no audit of the text of an image described |
| [`kpm`](https://crates.io/crates/kpm) | 1.0.1 | MIT | Compares or sets parameters of a running system with values from environment variables | No files, no judgement of its own |
| [`bulwark-core`](https://crates.io/crates/bulwark-core) | 0.1.1 | AGPL-3.0-or-later | Host scanner with rules in YAML, SQLite and ClamAV; one collector reads sysctl | Licence; running host |
| [`vps-ready`](https://crates.io/crates/vps-ready), [`pledgeshield`](https://crates.io/crates/pledgeshield) | 0.8.0, 0.0.2 | MIT OR Apache-2.0, MIT | Audit and hardening of a running server or PC | Judged by the description only: running host |
| [`systeroid-core`](https://crates.io/crates/systeroid-core) | 0.4.6 | MIT OR Apache-2.0 | Library of a replacement for `sysctl` | Reads and sets parameters; description names no judgement |
| [`reforge-sysctl-key`](https://crates.io/crates/reforge-sysctl-key) | 0.1.0 | LGPL-2.1-or-later | Normalises names of sysctl.d | Licence; names only |
| [`reforge-systemd-conf-files`](https://crates.io/crates/reforge-systemd-conf-files) | 0.1.0 | LGPL-2.1-or-later | Which configuration file of systemd replaces which | Licence; no content |
| `embedded-sec-uboot-env-audit`, `embedded-sec-device-tree-audit` | this repo | MIT OR Apache-2.0 | Kernel arguments. `sysctl.*` is named there as not judged | Other input |

`no_std` was not checked for these crates, because none covers the need. Decision: **CREATE**. No crate of this
repository is a dependency.

## Sources

All read on 2026-12-23. **No source code of the kernel, procps, BusyBox, systemd, kernel-hardening-checker or
`hardhat` was opened.** The texts are GPL or LGPL: facts only, nothing copied.

| Source | Used for |
|---|---|
| Kernel documentation 7.4.0: [`admin-guide/sysctl/kernel`](https://docs.kernel.org/admin-guide/sysctl/kernel.html), [`fs`](https://docs.kernel.org/admin-guide/sysctl/fs.html), [`net`](https://docs.kernel.org/admin-guide/sysctl/net.html), [`vm`](https://docs.kernel.org/admin-guide/sysctl/vm.html), [`sysrq`](https://docs.kernel.org/admin-guide/sysrq.html), [`LSM/Yama`](https://docs.kernel.org/admin-guide/LSM/Yama.html), [`kernel-parameters`](https://docs.kernel.org/admin-guide/kernel-parameters.html) | Meaning and range of values, settings that cannot be taken back, hexadecimal numbers |
| Kernel documentation 7.4.0: [`networking/ip-sysctl`](https://docs.kernel.org/networking/ip-sysctl.html) | Network settings, rules for `all` and an interface, effect of `ip_forward` |
| [`sysctl.conf(5)`](https://man7.org/linux/man-pages/man5/sysctl.conf.5.html) of 2025-05-29, [`sysctl(8)`](https://man7.org/linux/man-pages/man8/sysctl.8.html) of 2024-07-19 and [NEWS](https://gitlab.com/procps-ng/procps/-/raw/master/NEWS) of procps-ng (up to 4.0.8) | Format, order of `--system`, patterns from 4.0.0, exclusions from 4.0.5, empty values from 3.3.13, interface names with a dot |
| [`sysctl.d(5)`](https://man7.org/linux/man-pages/man5/sysctl.d.5.html), [`systemd-sysctl(8)`](https://man7.org/linux/man-pages/man8/systemd-sysctl.service.8.html), upstream state of 2026-12-13 (options up to version 262) | Format, separators, patterns, exclusions, order, interfaces that appear later |
| [BusyBox command help](https://www.busybox.net/downloads/BusyBox.html); names no version | `sysctl -p FILE`. The format of the file is **not documented** |
| [`core(5)`](https://man7.org/linux/man-pages/man5/core.5.html) | Pipe: absolute path right behind the bar, runs as root |
| [`systemd-coredump(8)`](https://man7.org/linux/man-pages/man8/systemd-coredump.8.html), read by the reviewer | `core_pattern` that begins with `@@` names a socket |
| [ArchWiki, Security](https://wiki.archlinux.org/title/Security) | `kernel.unprivileged_userns_clone` comes from a patch, not from the kernel |
| RFC 1812 sections 5.2.7.2, 5.3.8, 5.3.13.4; RFC 2827; RFC 3704 sections 2.2, 2.4, 4.1 | Redirects and routers, source address validation, strict and loose mode |

RFC 4861 and RFC 6980 were looked at. No rule of this package depends on them.

## Public API (sketch)

```rust,ignore
pub fn audit_sysctl<const N: usize>(files: &[ConfigFile<'_>], tool: Tool, role: DeviceRole) -> Report<N>;
pub fn visit_findings(files: &[ConfigFile<'_>], tool: Tool, role: DeviceRole, sink: impl FnMut(Finding)) -> SettingSet;

ConfigFile::plain(content);              // for `sysctl -p FILE`
ConfigFile::sysctl_conf(content);        // /etc/sysctl.conf
ConfigFile::new(Place, name, content);   // a file of a sysctl.d directory

enum Tool { ProcpsLoad, ProcpsSystem, BusyBoxLoad, SystemdSysctl, Unknown }
enum DeviceRole { Router, Host, Unknown }
struct Finding { severity, kind, file: Option<u8>, line: Option<u32> }
```

`visit_findings` returns the settings of the table without an evaluated line; `Report::missing()` holds the same.

## Which files and lines count

| Tool | Files | Order | Several lines for one setting |
|---|---|---|---|
| `ProcpsLoad` | all | as given on the command line (`sysctl(8)`) | last one |
| `ProcpsSystem` | `*.conf` in `/etc`, `/run`, `/usr/local/lib`, `/usr/lib`, `/lib` `sysctl.d`; the first directory wins for equal names; then `/etc/sysctl.conf` | by file name over all directories, `sysctl.conf` last | last one |
| `SystemdSysctl` | the same without `/lib` and **without `/etc/sysctl.conf`** | by file name | last one; an explicit name goes before a pattern |
| `BusyBoxLoad` | all | as given | not documented: every line is a candidate |
| `Unknown` | all | not known | every line is a candidate |

Assumptions, marked because the documentation does not say so in these words:

- procps writes line by line. So the last line counts also within one file, and a value that cannot be taken
  back (`kexec_load_disabled=1`, `modules_disabled=1`, `unprivileged_bpf_disabled=1`, `yama.ptrace_scope=3`)
  stays in place if an earlier line set it (`SCA-LATCHED`).
- Names are compared byte by byte. The manual pages say "lexicographic".
- Apart from `mmap_min_addr`, a number of more than 32 bits is refused by the kernel.
- `ip_forward` is 0 before the files are applied (documented default).
- Two files with the same name and place are both evaluated, in the order given.

procps before 3.3.17 (NEWS; manual page of 3.3.15) put `/run/sysctl.d` before `/etc/sysctl.d`, and its manual page
names no sorting over all directories. This is not modelled.

If every line is a candidate and the values differ, the result is `SCA-ORDER`, and every value is judged.

## Reading rules

| Input | This crate |
|---|---|
| Line that begins with `#` or `;`, blanks before it allowed | comment. BusyBox documents neither |
| `name = value` | divided at the first `=`; blanks at both ends of name and value are dropped |
| Separator | The first `.` or `/` decides (`sysctl.d(5)`). With `.` first, a `/` stands for a dot inside a name. procps says the same for VLAN interfaces in its NEWS. BusyBox and unknown tool: read the same way, `SCA-SEPARATOR` if there is a `/` |
| `net.ipv4.conf.eth0.100.rp_filter` | names an interface `eth0` with a part `100`. `SCA-INTERFACE-NAME`, value judged all the same |
| `-name = value` | `SCA-DASH`; value judged |
| `-name` | excluded from patterns: systemd, procps from 4.0.5 (`SCA-PATTERN-VERSION`). Otherwise `SCA-NO-EQUALS`. Behind a line that sets the same name: also `SCA-ORDER`, since it is not documented whether that line still counts. An interface that is excluded and has no line of its own is not covered by the pattern `*` |
| `*` as the interface | all interfaces that exist, and `all` and `default` unless they have their own line or are excluded. Tools other than systemd: `SCA-PATTERN-VERSION`, a weak value counts, a good one is not relied on |
| Other pattern for the interface | judged like a named interface, and `SCA-PATTERN` |
| Pattern elsewhere | `SCA-PATTERN` if it could match a setting of the table; not evaluated |
| Numbers | decimal, optional `-`. Hexadecimal is documented for `sysrq` only; elsewhere judged and `SCA-HEX`. A leading zero is accepted if octal and decimal agree, otherwise the value is unclear |
| Several numbers, quotation marks, comment behind the value, words such as `yes` | value unclear (`SCA-VALUE`) |
| Value outside the documented ones | `SCA-VALUE` |
| UTF-16 byte order mark | file not evaluated (`SCA-UTF16`) |
| UTF-8 byte order mark | dropped, `SCA-BOM` |
| NUL byte | line not evaluated, `SCA-NUL` |

An unclear value has the severity of the worst value of the setting. An empty value of a path setting is Low.

## How `all`, `default` and an interface combine

"Own" is the value of the interface. New interfaces get it from `default` (`ip-sysctl`, IPv6 part;
`sysctl.d(5)`, example 4). Interfaces that exist when the tool runs keep theirs.

| Setting | Documented rule (`ip-sysctl`) | Protected if |
|---|---|---|
| IPv4 `rp_filter`, `arp_ignore`, `arp_announce` | maximum of `all` and own | one of the two is not 0 |
| IPv4 `log_martians`, `secure_redirects` | on if at least one is on | one of the two is on |
| IPv4 `send_redirects` | on if at least one is on | both are 0 |
| IPv4 `accept_redirects` | forwarding on: both must be on. Forwarding off: at least one | forwarding on: one is 0. Off or unknown: both are 0 |
| IPv4 `accept_source_route` | both must be on | one of the two is 0 |
| IPv6 `forwarding` | `all` forwards between all interfaces and sets their value | `all` is 0 and no line sets 1 |
| IPv4 `forwarding`, `route_localnet`; IPv6 `accept_redirects`, `accept_ra`, `accept_source_route`, `force_forwarding` | **not documented** for this setting. For IPv6 the text says in general that `all` changes all interfaces, with an open question of its authors behind it | own value is good and `all` is not set to a bad one |

Evaluation, for new interfaces (`all` with `default`), existing ones (`all` with the pattern `*`) and each named
interface (`all` with its own line):

1. Result weak, or unknown with a line that sets the weak value: `SCA-WEAK` at that line. So `all.rp_filter=0` with
   `default.rp_filter=1` is weak, because existing interfaces do not get the value of `default`. Exception: if a named
   interface has a good line, a weak `all` counts for new interfaces only, and rule 2 or 3 covers the others.
2. New interfaces protected, existing ones unknown: `SCA-DEFAULT-ONLY`.
3. Otherwise unknown: `SCA-NOT-SETTLED`.
4. The line of a named interface does not change the result, because `all` decides: `SCA-NO-EFFECT`.

## Settings and severities

Severities are this package's own judgement. "R" is a router or an unknown role, "H" a host. Info is reported as
`SCA-NOTE`, everything else as `SCA-WEAK`.

| Setting | Value: severity |
|---|---|
| `net.ipv4.ip_forward`, IPv4 and IPv6 `forwarding`, `force_forwarding` | 1: Medium for host and unknown role. 0: Info for a router (not for `force_forwarding`) |
| `rp_filter` | 0: Medium R, Low H. 2: Info (loose; RFC 3704 does not recommend it for a network edge) |
| IPv4 `accept_redirects` | 1: Medium |
| IPv6 `accept_redirects` | 1: Medium; Info if IPv6 forwarding is on, since redirects are then ignored |
| `secure_redirects` | Nothing if redirects are off. Otherwise 0: Low; 1: Info, since `shared_media` overrides it (default: on) |
| `send_redirects` | 1: Low R, nothing H |
| IPv4 `accept_source_route` | 1: Medium |
| IPv6 `accept_source_route` | nothing: no value accepts more than routing header type 2 |
| `log_martians` | 0: Info |
| `accept_ra` | 1: nothing H, Info if IPv6 forwarding is on (advertisements are then ignored), else Low. 2: Medium R, Low H |
| `arp_ignore` | 0: Low R, Info H. 3, 8: Info |
| `arp_announce` | 0: Info |
| `route_localnet` | 1: Medium |
| `tcp_syncookies` | 0: Medium. 2: Low (documented for tests) |
| `icmp_echo_ignore_broadcasts` | 0: Medium |
| `bridge-nf-call-iptables`, `-ip6tables`, `-arptables` | 0: Low R, Info H. Always `SCA-MODULE` |
| `randomize_va_space` | 0: Medium, as `norandmaps` in `uboot-env-audit`. 1: Low |
| `kptr_restrict`, `dmesg_restrict` | 0: Low |
| `perf_event_paranoid` | below 0: Medium. 0, 1: Low |
| `mmap_min_addr` | below 4096: Medium, as in `kernel-config-audit` (own limit: one page) |
| `protected_symlinks`, `protected_hardlinks` | 0: Medium |
| `protected_fifos`, `protected_regular` | 0: Low |
| `suid_dumpable` | 1: High (the documentation calls it insecure). 2: Low |
| `core_pattern` | pipe to a program, or socket (`@`, `@@`; `systemd-coredump(8)`), in a directory that every user can write: High. Other pipe or socket: Low; `/bin/false` and `/bin/true`: nothing. File in such a directory: Low. Other file: Info |
| `sysrq` | 1 (every function), or a mask with 8 (dumps) or 64 (signals): Medium, as `sysrq_always_enabled` and `sysctl.kernel.sysrq=` in `uboot-env-audit` and `device-tree-audit`. It needs a keyboard or a serial console and gives no shell. Mask of only 16, 32 and 128 (sync, read-only, restart; together 176): Info. Other mask: Low |
| `yama.ptrace_scope` | 0: Low |
| `unprivileged_bpf_disabled` | 0: Medium |
| `bpf_jit_harden` | 0: Low |
| `unprivileged_userns_clone` | 1: Low. 0: `SCA-DISTRIBUTION`, because most kernels do not have it |
| `kexec_load_disabled` | 0: Low |
| `modules_disabled` | 0: Info. 1: Info (no module can be loaded after that) |
| `modprobe`, `hotplug` | program in a directory that every user can write: High. Unusual program: Low. `mdev` and `hotplug` for `hotplug`: Info |
| `panic` | 0: Info (the kernel stops and stays there) |
| `panic_on_oops` | 0: Info |

`no_hash_pointers` is Medium in `uboot-env-audit`: it shows real addresses. `kptr_restrict=0` prints hashed ones
and is therefore Low.

## Findings about files, lines and combinations

| Code | Severity | Condition |
|---|---|---|
| `SCA-NO-FILES` | High | no file supplied |
| `SCA-LIMIT` | High | a limit was exceeded; nothing was judged |
| `SCA-UTF16`, `SCA-NUL` | High | see reading rules |
| `SCA-TOOL` | Low | tool not stated |
| `SCA-NOT-READ` | Medium | the tool does not read this file |
| `SCA-REPLACED` | Info | a file of the same name in a higher directory replaces it |
| `SCA-BOM`, `SCA-CR`, `SCA-CHARACTER` | Medium | byte order mark; carriage return; control or direction character. First one of a file |
| `SCA-NO-EQUALS` | Medium | line without `=` |
| `SCA-NAME` | Medium | unusual character, empty part or `/` at the start of a name |
| `SCA-NAME-WRONG` | Medium | not a known name, but close to one: other letter case, other place, behind the wrong separator, or one letter off |
| `SCA-INTERFACE-NAME`, `SCA-SEPARATOR`, `SCA-PATTERN`, `SCA-PATTERN-VERSION` | Medium, Low, Medium, Medium | see reading rules |
| `SCA-EXCLUDED` | Info | a setting of the table is excluded from patterns |
| `SCA-DASH` | Low | a failure is not reported |
| `SCA-HEX` | Low | see reading rules |
| `SCA-VALUE` | worst value of the setting | value unclear |
| `SCA-ORDER` | Medium | different values, and the order is not known or not documented; or an exclusion behind a line that sets the same name |
| `SCA-OVERRIDDEN` | Low | a later line sets another value |
| `SCA-LATCHED` | Low | an earlier line cannot be taken back |
| `SCA-NO-EFFECT` | that of `all`, or Info | see above |
| `SCA-DEFAULT-ONLY`, `SCA-NOT-SETTLED` | Low; Info if the worst value of the setting is Info | see above |
| `SCA-INTERFACE` | Low | line for a named interface; tools other than systemd set it only if the interface exists |
| `SCA-MODULE` | Info | exists only while the bridge filter module is loaded |
| `SCA-DISTRIBUTION` | Low | setting of some distributions only |
| `SCA-RESET` | Medium, Low if the order of writing is not documented | `ip_forward` is changed after interface settings. By the documentation this resets configuration parameters; it does not say which |
| `SCA-OTHER` | Info | number of lines with settings outside the table |
| `SCA-MISSING` | Info | number of settings of the table without a line. Reported once |

## Invariants

- No text of the input in any output: no interface names, paths, values or file names.
- `len + dropped` is the number of findings.
- No panic on any input.

## Resource limits

32 files, 65,536 bytes in all, 256 lines for settings of the table. One line takes about 36 bytes in the table on a
32-bit target, together about 9 KiB of stack (estimate). Work: one pass over the text, with the names of the table
compared for each line, then at most a few comparisons of each pair of table lines (at most 256 times 256).

## Error model

No errors. What cannot be judged is a finding.

## Dependencies / features

None at run time. `alloc` and `std` are reserved. `proptest` for tests, `libfuzzer-sys` in the fuzz package.

## Licensing rationale

Written independently from the documentation above. MIT OR Apache-2.0.

## Threat model

- Hostile file: bounded work, checked access.
- Leak: excluded by the types. `Debug` of a file shows lengths only.
- Somebody who writes a file so that a weak setting is not seen: other spellings of names, numbers and separators
  give a finding. Limits: names that are more than one letter off, and names with a short last part, are only counted in `SCA-OTHER`.

## Synthetic examples

```text
net.ipv4.ip_forward = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.accept_redirects = 0
```

Router, procps: forwarding is intended; the maximum rule makes `all` sufficient for `rp_filter`; with forwarding
on, one 0 is enough for `accept_redirects`, but only `default` has it here. So new interfaces are protected and
existing ones are not known to be (`SCA-DEFAULT-ONLY`).

## Acceptance cases

1. The same setting in two files: the later name counts for `--system` and systemd, and the values are both judged
   for an unknown tool.
2. `/etc/sysctl.conf` is not read by systemd.
3. `all.rp_filter=0` for a router is Medium, with `default` 0 or 1; `all=1` settles it.
4. `eth0.accept_redirects=0` with `all=1` and forwarding off has no effect.
5. `net.ipv4.conf.eth0/100.rp_filter` and `net/ipv4/conf/eth0.100/rp_filter` are one setting.
6. `Kernel.sysrq`, `kernel.suid_dumpable`, `net.ipv6.conf.all.rp_filter` give `SCA-NAME-WRONG`.
7. A marker placed at any position of the input never appears in the output.

## Validation status

NOT_RUN.
