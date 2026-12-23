# Design

## Structure

| Module | Task |
|---|---|
| `text` | parts of the input, joined lines, words, patterns, without a copy |
| `settings` | documented names with their place and first version; the values of a part of the text |
| `reader` | walks over the text, keeps defaults and the current module, reports unclear lines and values |
| `policy` | what the caller knows; which versions have which fixes |
| `hosts` | entries of lists of hosts, and both lists together |
| `users` | rules of `auth users` |
| `place` | what a path is known for, which path lies below another |
| `options` | `refuse options` and `incoming chmod` |
| `commands` | programs that the daemon starts |
| `secrets` | texts of the secrets files |
| `judge` | each module with the settings that act together, then the daemon |
| `finding` | results |

## Decisions

- **Two walks.** The first one collects path, write access and name of each module, because a secrets file or a command can lie in a module that comes later. The second one judges. Only this short list is stored, not the values.
- **Defaults count from their place.** The reader keeps the defaults and gives a module those that stand before it. So a late default is handled as the manual says, and it also gets a finding.
- **Undocumented cases are reported and judged.** For a setting that stands twice the last one is judged, for modules both. A `;` line is not read as a setting. The finding is Medium because a protection may not exist.
- **An unclear value has the weaker meaning:** `read only = maybe` is writable, `use chroot =` is off, an unknown word behind a user is `:rw`.
- **A setting that the version does not have is not counted.** Otherwise `auth digest` or `proxy protocol hosts` would look like a protection on an old version.
- **A module that nobody can use gets one finding.** Its other weak points would be noise. The message says that the rest was not judged.
- **Path and openness are two findings.** `RSY-OPEN-READ` stays Medium, and `RSY-PATH-SENSITIVE` carries the High. Each can be repaired alone.
- **A public mirror is Info, but only if the caller says so,** and never if clients can write it or its path is private.
- **A limit by address lowers a finding by one step.** An address is no proof of who is there.
- **A mask or pattern that may fit everybody counts as very large** in `hosts allow`, but never as everybody in `hosts deny`. So both errors make the result stricter.
- **A tunnel or proxy on the same machine is not "only this machine".** With `Reach::Tunnel` or `proxy protocol` a loopback address does not lower a finding.
- **Rules for users are read in two ways** if the list starts with a comma, a name has a blank and the version has no fix for CVE-2026-70463. The weaker reading counts, and there is a finding.
- **Versions.** The crate does not list weaknesses. It knows which versions have the published fixes, since almost all older ones lack some that need no login. 3.5.0 and 3.5.1 lack only one, which costs time but opens nothing, so they are Medium.
- **An unset `use chroot` is Info.** The daemon tries it, and with root it usually works.
- **Things that are true for most modules are reported once,** with a count.
- **Passwords leave the module `secrets` only as a rating.** The rules are those of `embedded-sec-hostapd-config-audit`, plus the user name.
- **Severities fit the neighbours.** Writing without a password is High as in `embedded-sec-smb-config-audit`.

## Alternatives not chosen

- Extending `embedded-sec-smb-config-audit`: the files look alike, but names, defaults, lists of hosts and logins are different. In rsyncd, both lists together are open for the rest, and there is no guest account.
- A dependency on it for reading the text: the repository keeps the crates independent of each other.
- Following `&include` with texts from the caller: files can be nested and named by folder, so the caller has to know the order anyway. The finding says that something is missing.
- One finding for each published weakness: such a list is old after a month. `embedded-sec-advisory-match` compares versions with advisories.
- Returning the parsed file: it would hold names, paths and passwords.
