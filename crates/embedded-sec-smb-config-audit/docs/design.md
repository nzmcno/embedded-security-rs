# Design

## Structure

| Module | Task |
|---|---|
| `text` | lines, continuations, names, values, lists, addresses, without a copy |
| `settings` | tables of the names of Samba and ksmbd: what is judged, only known, removed |
| `values` | documented values: yes and no, protocols, transports |
| `reader` | walks over the text; which value counts in a section; list of the shares |
| `policy` | what the caller knows; whether an interface or address is outside, inside or unknown |
| `syntax` | judges line by line: names, sections, values, included files |
| `commands` | programs that the server starts |
| `server` | protocols, logins, password files, role |
| `hosts` | `hosts allow` and `hosts deny` |
| `exposure` | interfaces and ports |
| `shares` | each share with the defaults from `[global]` |
| `finding` | results |

## Decisions

- **The program is part of the policy, not guessed.** The same line can mean the opposite: with two equal settings, Samba takes the last one and ksmbd the first one.
- **The version is optional, and a missing one counts as the worst.** The finding then has a kind of its own (`SMB-SMB1-DEFAULT`), which says that the version is not stated.
- **No parsed configuration in the API.** It would hold names and paths. The caller gets findings.
- **The text is read again for each share** instead of being stored. This costs time, not memory. The number of shares is limited, so the work is, too.
- **Names are compared like the program does it.** Settings: in Samba without blanks and letter case, in ksmbd without letter case only. A setting of ksmbd with other blanks is reported and not judged, since ksmbd ignores it. Shares: letter case does not matter, blanks do.
- **A value that is not documented is judged as the weaker one,** and reported. An example: `read only = perhaps` counts as writable. A word in quotes is such a value.
- **Guests.** In Samba, `guest ok` without `map to guest` has a kind of its own, but the same severity: a client without a name still gets in. `guest only` counts like `guest ok`. `invalid users` with the guest account does not make the finding milder, since a client without a name may be another user. In ksmbd, no list of users makes it milder.
- **Defaults behind a share.** Samba copies the defaults of `[global]` when a share begins. If a later one exists and the share does not set it, `[global]` is read again up to the header of the share. Only then, so the usual file costs one walk for each share.
- **Two lists of hosts.** A client has to pass the list of the server and that of the share. Each is judged alone.
- **A share is judged with the settings that act together:** guests, write access, list of users, limits by address, `force user`.
- **A firewall makes findings about interfaces Low, not those about guests.** The inner network can still connect.
- **Severities fit the neighbours.** A service that can be reached from outside is High, an unknown interface Medium, with a firewall Low, as in `embedded-sec-dnsmasq-config-audit`. Write access without a password is High, as in `embedded-sec-snmpd-config-audit`. `embedded-sec-openwrt-config-audit` does not judge file shares.
- **Limits by address lower a finding by one step only.** An address is no proof of who is there.
- **Names of settings that are known and not judged are in the table, too.** Only so can a typing error be told from an irrelevant setting.
- **Commands** are judged by three questions: does one run, with which rights, does text of a client reach it.

## Alternatives not chosen

- Extending `embedded-sec-openwrt-config-audit`: it reads UCI files. The names, defaults and rules are others.
- One table for both programs: 29 names of ksmbd that are judged have other rules for repetition, sections and values.
- Following `include`: the crate opens no files. The caller can put the content in place.
- Reading the version from the text: it is not in it.
