# Design

## Structure

| Module | Task |
|---|---|
| `text` | lines, keywords and arguments, split as sshd does it |
| `keyword` | the keywords of OpenSSH 10.6 and where they may stand |
| `value` | values of the judged keywords |
| `algorithm` | algorithm lists, ratings, weak defaults |
| `settings` | layers of values, defaults, state of a keyword for a connection |
| `access` | findings that depend on several keywords: logins, root, forwarding |
| `report` | the two passes over the text |
| `finding` | results |

## Two passes

1. Collect the first value of each keyword outside of conditional `Match` blocks. `Match all` has a layer of its own, because it replaces global values for keywords that sshd evaluates for each connection.
2. Go through the lines again. Findings about a single line are reported at once. At the end of each conditional block, `access` computes the findings with the values of the block over the global ones, and those that the global state does not have are reported. At the end the same is done for the global state.

A second pass over the text is cheaper than a list of blocks, whose number has no limit.

## Decisions

- **No parsed configuration in the API.** It would hold user names and paths, or leave them out and be misleading.
- **Three states.** Each login method is on, off or unknown. "A password alone is enough" needs methods that are certainly on. `SSHD-VALUE-UNKNOWN` and `SSHD-KBDINT-UNCLEAR` appear if a password may be enough.
- **The version is optional, and unknown without it.** Defaults that never changed from 6.0 to 10.6 are assumed with one Info finding. The others are unknown: `PermitRootLogin`, keyboard-interactive and the algorithm lists changed; `PasswordAuthentication` and `UsePAM` did not change upstream, but distributions often change them, and they decide about passwords. With a stated version, upstream defaults are used for these as well.
- **`AuthenticationMethods` as a set of sets.** There are six methods, so 64 combinations fit the bits of a `u64`. A password is a second factor only if no list can be completed with `password`, `keyboard-interactive` and `none`.
- **An unreadable value is not missing.** It has its own finding and does not cause a second one about a default.
- **Findings about what is allowed use the line that allows it.** If a block changes the meaning of a global line, the finding names the `Match` line and refers to the other one.
- **A weaker value in a block always gives a finding**, `SSHD-MATCH-LOOSENS` if there is no better one, because a second block may complete it.
- **Info findings are not repeated for blocks.**
- **A NUL byte ends the audit.** sshd copies each line up to that byte without its line feed, so the next line belongs to it. Evaluating the lines as they look would report values that do not count.
- **An earlier `Match all` wins over a later block**, because sshd takes the first value among the blocks that match.
- **Keyboard-interactive up to 8.6** follows `ChallengeResponseAuthentication`. It overwrites the global `KbdInteractiveAuthentication`; only a value in a `Match` block can still switch the method off.

## Severities compared

- Root with a password is High, other accounts with a password Medium: root exists everywhere and is the first name that is tried.
- What makes sshd refuse to start is High although it is not weak. On a device without a console it means a lost device.
- `SSHD-NO-LOGIN` is Low in a `Match` block, since blocking some users is usual.
- `SSHD-VALUE-IGNORED` is Medium if the ignored value is stricter: the owner believes in a protection that does not exist.
- An unknown value is Medium where a password or root depends on it, else Low. An unknown keyword or algorithm is Medium in a file, because sshd may refuse to start.

## Ratings of algorithms

They follow `embedded-sec-ssh-policy`, which names the source of each. Weak: `none`, RC4, ciphers with a 64-bit block, key exchange with a 1024-bit group or RSA key or with SHA-1 group exchange, `ssh-rsa` and `ssh-dss`. Legacy: CBC ciphers, `hmac-md5`, `hmac-ripemd160`, tags cut to 96 bits, `diffie-hellman-group14-sha1`, the first `sntrup` method. Differences:

| Case | `ssh-policy` | This crate | Reason |
|---|---|---|---|
| Names | all registered ones | those that OpenSSH had from 6.0 on, others are unknown | sshd refuses other names |
| Severity of weak, legacy and unknown names | High, Medium, Low | Medium, Low, Medium (Low in the output of `sshd -T`) | High is kept for logins without enough proof and for a server that does not start. A weak name is used only if the client agrees. An unknown name in a file can keep sshd from starting |
| Short MAC tags (`umac-64`) | own Low finding | none | part of the current default |
| MACs if all ciphers have their own | not rated | rated | the cipher list may change with the version |
| CBC with encrypt-and-MAC, Terrapin | findings | none | they depend on the client and on the patch level |
| No post-quantum key exchange | Info | none | same reason |

`ssh-policy` sees what a server offers. This crate sees what is written, before the server runs. Using both is useful.

## Alternatives not chosen

- Depending on `sshd-config`: needs `std` and Rust 1.98, and keeps every value.
- Evaluating `Match` for a given user and address: `sshd -T -C` does this better.
- A caller-defined policy: more API without a known need. Findings can be filtered by code.
