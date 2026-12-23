# Design

## Structure

| Module | Task |
|---|---|
| `text` | words, numbers, networks, paths, without a copy |
| `tables` | names of all settings, number of values, first version; remembers the last place of each setting |
| `reader` | lines and comments, checks of characters and private keys |
| `policy` | what the caller knows |
| `sources` | how many sources there are and how many have authentication, for all programs |
| `chrony`, `ntp`, `timesyncd`, `busybox` | one program each: follow the lines, then judge the whole |
| `keys` | key files |
| `finding` | results |

## Decisions

- **No parsed configuration in the API.** It would hold names, addresses and keys. The caller gets findings.
- **The caller names the program.** Guessing it from the text would be silent when wrong: `server a.example` is valid in three formats.
- **One table of names for each format**, also for settings that are not judged. Only so can an unknown setting be told from an irrelevant one, or from one of another program.
- **Lines first, then the whole.** Most judgements depend on lines that follow later, such as `keyfile` or `minsources`. The state has a fixed size. Only the key numbers of ntpd need a second walk over `trustedkey`.
- **Missing settings are judged**, since open settings are the defaults of ntpd. An empty file is not clean.
- **IPv4 and IPv6 are judged apart.** A restriction for one of them leaves the other open.
- **Networks shorter than /8 or /16 count as everybody**, so that two halves of all addresses do not pass. The private and link-local ranges of IPv6 are excepted.
- **Repeated values.** Where the manual says that the last one counts, it is used, and the finding is Low. Where it says nothing, the worse value counts.
- **NTS before version 4.0 of chrony is no protection.** Without a version, NTS or `authselectmode` in the text shows that chrony is newer.
- **A limit counts only if it limits something.** `maxchange` above one day, or after more than 100 updates, and `tinker panic` above one day are judged as if they were not there. Both numbers are far above every example in the manuals (1000 seconds), so that no sensible value is touched.
- **`restrict source` decides for the sources.** Without it, the default restriction does. A line for port 123 is more specific than one without, and answers come from this port.
- **The same type of key has different names** in the three programs. A name from another program is reported as unknown, since the program may refuse the key.
- **Key files have a function of their own**, so that their text never has to be given to `audit`.

## Severities compared with other packages

| Subject | Here | Elsewhere | Reason |
|---|---|---|---|
| Service open to everybody | time: Medium | DNS: High in `embedded-sec-dnsmasq-config-audit` | an answer about the time is as long as the request and tells nothing private. Open queries of ntpd have long answers and are High, as DNS |
| Behind a firewall | Low | Low there | same |
| Path below `/tmp` | High for keys, further files and programs; Medium for logs and the drift file | High for programs there | a replaced log or drift file does not hand over control |
| Further file not supplied | High, Info with `with_all_files` | same there | same |
| Program keeps root | Medium | Medium there | same |
| Time without authentication, steps at any time | Medium | an offset beyond the limit is Medium in `embedded-sec-ntp-observation`, an answer that fits no request is High there | here a protection is missing, and an attacker still has to be on the way. There a packet shows an attack |

## Alternatives not chosen

- Building on `chrony-confile`: it covers one of five programs, needs Rust 1.95 and `thiserror`, and keeps values in owned types by its documentation.
- One package for each program: the judgement about sources, steps and keys would exist several times.
- Reading `systemd` units for options such as `-g`: `embedded-sec-systemd-unit-audit` reads units. The policy asks for the one option that matters here.
- A narrower judgement of `maxchange`, for example against 1000 seconds: a limit that is right for one device is wrong for another.
- A finding for each number of a certificate set: it would need a table of numbers. Set 0 and all others are told apart.
