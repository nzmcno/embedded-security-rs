# Design

## Structure

| Module | Task |
|---|---|
| `input` | files, order and replacement |
| `lines` | lines, continued rules, misleading characters |
| `rule` | expressions: key, braces, operator, value, escapes |
| `pattern` | patterns of udev against names of usual devices |
| `device` | table of devices, kinds, what conditions leave |
| `jumps` | labels, and which devices a `GOTO` keeps away |
| `value` | substitutions, and who chooses their text |
| `command` | programs, shells, arguments, places |
| `secret` | text that looks like a password |
| `judge` | goes through the rules |
| `finding` | results |

## Decisions

- **The text is copied, one rule at a time.** Continued lines have to be joined and escapes removed. A buffer of 4096 bytes on the stack does both. Limits for the number of rules are not needed, because no rule is kept.
- **Rules that udev ignores are judged as if they worked.** Whoever sees `MODE=="0666"` in the report repairs it, and then memory is open. Releases also differ in what they ignore. Labels, jumps and closed devices of such a rule do not count, since that would hide something.
- **A set of possible devices instead of a guess.** Looking for names such as `mem` in the text would miss `KERNEL=="m?m"` and `KERNEL!="null"`. Each condition removes entries of a table of 101 usual device files, kept as the bits of a `u128`. A device is removed only if the condition excludes it for certain. The comparison keeps all reachable places of the name in a `u32`, so its work is the length of the pattern times that of the name, without recursion or going back.
- **The most serious kind that is left counts.** A doubtful condition can raise a finding, never remove it.
- **What a condition does not say is `Unknown`, not "fine".** 0666 for an unknown kind is Medium. If one name in `KERNEL=="null|own"` is not known, the rule is not "usually open". If the subsystem has only one kind, as `block` does, that kind counts.
- **"Restricted" and "certain" are two things.** Any condition that is not explained turns "all devices" into "unknown". Only a condition that picks a product or a place lowers High to Medium. `DRIVERS=="hid-generic"` or `ATTRS{idVendor}=="?*"` fits every keyboard.
- **`!=` on an attribute in front of `GOTO` keeps nothing away**, because udev(7) says that the condition is false if the attribute cannot be read. USB devices always have `idVendor`, so for them the usual form still counts as certain.
- **Jumps by scope.** Between a `GOTO` and its label, the opposite of the condition holds. Several jumps can overlap. When one lands, restrictions that began on its way are dropped, because these devices never saw them. If the rule in front of the label is always skipped, only the arriving devices are left. This covers the usual form with one section for each kind of device. If a table is full, nothing counts as skipped.
- **Text is judged by who chooses it.** `$attr{serial}` comes from the device. `ID_*` properties are counted as cleaned; that udev replaces unusual characters in them is from general knowledge, not from a manual that was read, so a shell still gives Low. `ID_SERIAL`, `ID_MODEL` and four others are not: published rules of systemd set them from `$attr{...}` for some disks, and udev(7) says that `ENV{}` is not cleaned unless `string_escape=replace` is set. Everything unknown is Medium in a shell.
- **`$$NAME` in a shell gives no finding.** The shell inserts the variable itself and does not read it as a command.
- **No recursion for a shell in a shell.** The outer text is divided at `;`, `&`, `|`, brackets and backticks, and each part is judged once. Another shell inside gives `UDEV-PROGRAM-UNCLEAR`.
- **One finding of a kind for each rule**, so a value that inserts the same thing three times is reported once.
- **A missing comma is accepted.** `udevadm verify` treats it as style, so the rule works.
- **Files are sorted here**, so callers do not have to know the order. The position in findings is that of the caller.
- **mdev.conf is out of scope.** It shares the purpose but neither format nor keys.

## Severities, and the same subject in sibling packages

| Subject | Here | Sibling |
|---|---|---|
| program or file where every user can write | High | `SUA-WRITABLE` High |
| program below `/home`, `/media`, `/mnt` | Medium | none. Reported here because udev handles media itself, and a rule could start a program from one |
| script, other program | Info | `SUA-SCRIPT`, `SUA-PROGRAM` Info |
| command that cannot be followed | Medium | `SUA-UNCLEAR` Medium |
| debug server | High | `SUA-DEBUG` High |
| Telnet, rsh; FTP; finger | High; Medium; Low | `SUA-CLEAR-TEXT` the same |
| `nc`, `socat` | Medium | `SUA-NET-TOOL` Medium |
| secret | Medium | `SUA-SECRET` Medium |
| mounting media without `nosuid` and `nodev` | Medium | `embedded-sec-fstab-audit` Medium for removable media |
| UTF-16, NUL | High | `FSTAB-UTF16`, `FSTAB-NUL`, `SUA-NUL` High |
| carriage return | Medium | `SUA-CR` Medium |
| limits for size, length and number of files | High | `SUA-TOO-LARGE`, `SUA-LONG-LINE`, `SUA-TOO-MANY-FILES` High |
| unknown key, broken line | Medium | `SUA-KEY` (known key in another spelling), `SUA-LINE` Medium |

Reasons for the others:

- **Memory, storage, input, all devices: High.** Whoever writes to memory or a disk is root. Whoever reads them sees keys and files. Whoever reads input sees passwords.
- **Console: reading High, writing Medium.** Reading shows what is typed; writing only disturbs or deceives.
- **USB: High for all devices, Medium for certain ones.** Reading is Info, because 0664 is in the published rules of systemd.
- **Certain input devices: Medium.** A rule for one game controller is not one for the keyboard. The text does not tell which one it is, so it does not become Low.
- **Storage stays High for certain devices.** A disk that has a serial number is a disk.
- **Serial, I2C, SPI, watchdog, TPM, cameras: Medium.** What this allows depends on what is connected.
- **GPIO read: Low; clock and radio switch read: Info.** 0664 is usual for the last two.
- **Usually open devices: Info**, not silence, so that the owner sees that the rule was understood.
- **A group is one step less than everybody**, since somebody has to add an account to it. An unusual account for memory is Medium, as it is as good as root.
- **`uaccess` is Info or Low.** Only the person who sits at the device gets access, and often this is the purpose.
- **Too many labels: Medium, not High**, because all rules are still judged, only more strictly.
- **USB authorisation: Low.** It is the default of the kernel. The finding matters if the owner switched the default off.

## Taken from sibling packages

- `embedded-sec-systemd-unit-audit`: the lists of names in `secret.rs` and its functions; in `command.rs` the lists of shells, keywords, debug servers, network tools, interpreters and services, and the functions for writable places, base names and assignments. Changed: relative paths start at `/usr/lib/udev`, there are no specifiers, and `parse_bool` is replaced by a list. Changes belong in both packages.
- `embedded-sec-bluez-config-audit`: the shape of `Findings`, the test for misleading characters, and the layout of tests.

There is no dependency between them.

## Assumptions without a source that was read

- `ID_*` properties other than the six in `src/value.rs` have unusual characters replaced.
- `static_node` takes effect whatever the conditions of the rule say. Published rules use it behind `ACTION!="add", GOTO=...`.
- Backslash, `^` and names such as `[:digit:]` in patterns mean what they mean for `fnmatch`. The manual names only `*`, `?`, `[]`, `!` and `|`. Named classes count as "can match".
- Thunderbolt has an attribute `authorized` like USB.
- 100 is the group `users` on many systems.
- How udev treats a NUL byte or a carriage return.

## Alternatives not chosen

- Asking `udevadm test`: needs the running device.
- A simulated device tree: the owner would have to describe each device.
- A list of parsed rules in the API: it would hold names, paths and possible secrets.
- Judging rights over all files, with the last rule counting: which rules match the same device is not known, so a later 0600 could hide an open device.
