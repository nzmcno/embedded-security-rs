# Design

## Structure

| Module | Task |
|---|---|
| `text` | strings and names with their escapes, comments, encodings, secrets in a line |
| `lexer` | words, strings and signs, with line numbers |
| `reader` | groups, lists and values as a stream of events; syntax, repeated names, limits |
| `setting` | table of settings: name, form, places where it is read, places where it does nothing, first version |
| `values` | form of a value, the settings of one group, comparison of versions |
| `config` | findings about `swupdate.cfg` |
| `description` | findings about `sw-description` |
| `part` | table of handlers, patterns for hardware |
| `path`, `address` | where a path or a URL leads, judged by its text |
| `setup`, `finding` | public types |

The text is read once. The reader sends events and keeps no tree. Only the settings of the group that is open are held, as pieces of the input. Nothing of that leaves the crate.

## Decisions

- **The caller states whether signatures are required.** It is a decision at build time. A key in the text could give a false impression, so nothing is concluded from it. `Unknown` counts as "not required" and has its own finding.
- **Every entry with a file needs a hash.** The rule does not depend on the list, the handler or the board. This way a new or unknown handler, or a list with a typing error, cannot hide a file.
- **All boards, collections and modes are judged.** Which one a device picks is not in the text.
- **Links, includes and variables of a build system are findings.** What they would bring is unknown, so nothing is called missing at that place, and nothing is called fine.
- **The caller also states TLS of the web server and the kind of update server.** Both are decided outside of the file. The defaults are the unsafe case: no TLS, and any server. A certificate in the file is no proof of TLS, and `server` in the file is no proof of the server, since an option replaces it.
- **A wrong place is not an unknown name.** `userid` in `globals` looks like a protection. The table has two lists of places for each name: where it is read, and where people write it without effect. Only the first can count as a protection.
- **A value of the wrong type is dropped.** SWUpdate keeps its default then. So the finding about the form comes together with the one for the missing protection.
- **Versions count against a protection, not for it.** With a stated version, a setting that is too new is dropped. Without one, `user`, `crl-path`, `update-type-required` and closed sockets do not count.
- **Unknown names are Medium, also in groups for Lua modules.** A wrong letter in `no-downgrading` turns it off, and SWUpdate gives no hint in the text. A module can have names of its own, but the text does not show the difference between such a name and `strictsl`. Lower would hide a lost protection, High would be wrong for right names.
- **For Lua servers, only names of the client for hawkBit are called ineffective** (those that `wfx` ignores, too). An own module may read any other.
- **Programs and their groups are matched at the end.** `processes` can stand before or after them. 16 of each are kept as pieces of the input; what does not fit is judged as the worst case.
- **No recursion.** Both formats allow any nesting. The reader has 16 levels; whatever is deeper is skipped by counting brackets, with a finding of severity High.
- **One reader for both formats.** JSON is libconfig with fewer freedoms here: the differences are a handful of checks.
- **Escapes are replaced while a text is compared.** `"\x73ha256"` is `sha256` without a buffer.
- **Reading goes on after a syntax error.** SWUpdate refuses the text, but the owner should see everything in one run. Only the first error is reported, since one often causes others.
- **Targets are compared by a sum of hashes.** The order of the images does not matter then, and no list is needed. The hash (FNV-1a) is not cryptographic. The text belongs to the caller, who gains nothing from a collision.
- **Names repeated in open groups only.** 128 places are shared by all groups that are open, and are free again when a group ends. Names in quotes, a syntax error in libconfig, are not compared: long comments between the pieces of such names would be read again for each comparison.

## Severities compared

- Missing hash: High for signed images, since SWUpdate refuses them, and High if nothing is known. Medium if signatures are not required: who can change a file can then change its hash.
- Plain HTTP and unchecked certificates: High without signatures, because the connection is the only protection. With signatures Medium, since tokens can be read and updates can be withheld.
- Both are equal, because a connection without a check of the certificate is not better than none against an active attacker.
- A web server without a password and one with half of the settings are equal before 2026.12, since both let everybody in. Since then, half of them lets nobody in. That is a fault, not a danger, so Medium.
- `SWU-CONTROL-SOCKET-OPEN` is High without signatures and Medium with them, like an unchecked certificate: whoever reaches the socket can hand over an image, and only the signature protects. A user on the device is needed first, but a network service that was taken over is one.
- `SWU-PROGRESS-SOCKET-OPEN` is Low, because the socket gives out information and takes no commands.
- `SWU-RUNS-AS-ROOT` is Medium and `SWU-PROCESS-AS-ROOT` Low: the first talks to the network, the second is any program of the owner.
- `SWU-USER-BY-NAME` is Low and comes in addition to the protection: the name counts since 2026.12, but the text does not show whether the device knows it.
- `SWU-RESULT-FIXED` is Medium, like `SWU-MARKED-GOOD`: the new software counts as working before it ran. `SWU-DRY-RUN` is High, since no update is installed.
- `SWU-SETTING-NO-EFFECT` and `SWU-SETTING-OVERRIDDEN` are Medium where the owner may rely on the setting, else Low.
- `SWU-WEB-SERVER-KIND` is Low: a remark on settings that are right for one of the two web servers and do nothing in the other.
- `sw-description-max-size` has no finding: a missing limit costs memory, and the text is checked by its signature.
- `SWU-NO-REVOCATION-CHECK`, `SWU-OLDER-IMAGES`, `SWU-PATH-*`, `SWU-SIGNERS-NOT-LIMITED`, `SWU-DECRYPTION-KEY` and `SWU-ONE-COPY` have the severities of the same situations in `embedded-sec-rauc-config-audit`.
- `SWU-ANY-CERTIFICATE` is High: with it, anybody can sign. `SWU-SIGNER-NAME-BYPASS` is High. The bypass alone would be Medium, since the certificate still has to come from the trusted authority. But the same setting and versions have a double free before the signature is checked, which needs no key at all. One finding covers both, because they always appear together and have the same remedy. Without `forced-signer-name` neither error exists, and `SWU-SIGNERS-NOT-LIMITED` is Low, because then nobody relies on the name.
- `SWU-SETTING-UNUSED` is Medium: a protection that is written down and has no effect. It needs a stated `Rsa` or `Gpg`; nothing is said for `Required`.
- Lua scripts are Info, shell scripts Low, because the documentation of SWUpdate advises against the latter. An embedded script is Low: it is covered by the signature, but it can change what this crate judged.

## Alternatives not chosen

- Following `ref`: the rules for the search depend on board and mode, and a chain of links needs a limit. A finding is honest and small.
- Using a crate for libconfig: see the specification.
- Comparing an image with a configuration, for example the version with `no-downgrading`: SWUpdate does this before it installs.
- A caller-defined policy: more API without a known need. Findings can be filtered by code.
