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
- **Two names of settings in one text are compared like the program does it:** in Samba without blanks and letter case. In ksmbd this is not documented. The setting is judged and the spelling is reported.
- **A value that is not documented is judged as the weaker one,** and reported. An example: `read only = perhaps` counts as writable.
- **Guests.** In Samba, `guest ok` without `map to guest` is reported with a kind and a severity of its own. The manual says that such shares do not work for unknown names. It does not say that nobody without a password gets in.
- **A share is judged with the settings that act together:** guests, write access, list of users, limits by address, `force user`.
- **A firewall makes findings about interfaces Low, not those about guests.** The inner network can still connect.
- **Limits by address lower a finding by one step only.** An address is no proof of who is there.
- **Names of settings that are known and not judged are in the table, too.** Only so can a typing error be told from an irrelevant setting.
- **Commands** are judged by three questions: does one run, with which rights, does text of a client reach it.

## Alternatives not chosen

- Extending `embedded-sec-openwrt-config-audit`: it reads UCI files. The names, defaults and rules are others.
- One table for both programs: 29 names of ksmbd that are judged have other rules for repetition, sections and values.
- Following `include`: the crate opens no files. The caller can put the content in place.
- Reading the version from the text: it is not in it.
