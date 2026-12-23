# Design

## Structure

| Module | Task |
|---|---|
| `text` | lines, fields, escapes, paths, numbers |
| `entry` | an entry, its options, the switches after the last option, passwords |
| `family` | types, and which options are known for each |
| `place` | what a mount point is for, and which protections belong there |
| `special` | memory, kernel interfaces, FAT, integrity |
| `network` | NFS, SMB, sshfs, FUSE, 9P |
| `report` | goes through the lines and compares them |
| `finding` | results |

## Purpose and place

The mount point says what a mount is for (`purpose`). A type, a source or the caller can say more about where the content comes from (`place`). Both are needed: a network share at `/usr` has programs, so `noexec` would be wrong there, but device nodes from a server are worse than from the own flash. The finding carries `place`, and its names say whether it rests on the path, on the type or on the caller.

## Reader

The same line means different things for util-linux, BusyBox and systemd. The caller names the reader. Without a name, only what holds for all of them counts, and the finding says what is uncertain. The crate does not guess from options such as `x-systemd.*`, since util-linux accepts them as well.

## Walks instead of tables

The number of lines has no limit, and there is no heap. For each entry one walk over the text answers four questions: same mount point before, parent after, original of a bind mount, upper layer in memory. All walks share a budget of 8,000,000 bytes, paid before the walk starts. If it is used up, walks are empty, `FSTAB-WORK-LIMIT` (High) appears, and hints are no longer called unused.

## Decisions

- **No scan for a missing `/tmp` protection.** Without a line for `/tmp`, the crate says that there is no line, not that `/tmp` is unprotected.
- **Bind options that are ignored are one finding.** Reporting each protection as missing as well would say the same three times.
- **A bind mount takes the options of the original only from one level.** The options of a bind of a bind stay unknown and count as missing.
- **Escapes are resolved before options are split.** `\054` is a comma then. Real readers may do it the other way round, therefore the finding.
- **An unknown option is Low, an option that is known to matter is Medium.** Most unknown options are typing errors, or tuning of a type.
- **Passwords by name of the option.** Findings cannot hold text, so there is nothing to redact.
- **For ssh options the weakest counts**, since ssh takes the first of two and mount the last.

## Severities compared

- `nosuid` is Medium where others can place files, Low elsewhere: a setuid program has to get there first, which takes root or access to the medium.
- `nodev` is Medium only for content from outside: on the own flash, making a device node takes root.
- `noexec` is never more than Low, since interpreters go around it.
- A writable root is Medium. It is no way in, but it lets an attacker with root stay.
- A password in the file is High, as in `embedded-sec-account-file-audit` for readable secrets. In a comment it is Medium, since it may be old.
- NFS without protection is Medium, like a readable community in `embedded-sec-snmpd-config-audit`.
- Info for `hidepid`, since the protection breaks common programs.

## Alternatives not chosen

- Reading `/proc/self/mountinfo`: it shows the real state, but only on the running device. The input here is an image.
- A parsed table in the API: it would hold hosts and passwords.
- Checks of `passno` and missing directories: `findmnt --verify` does that.
