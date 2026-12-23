# Design

## Structure

| Module | Task |
|---|---|
| `input` | what the caller supplies; `Debug` shows lengths only |
| `item` | the judged settings, their names in both families of versions, the weaker value of each switch |
| `name` | looks up names: judged, known, similar, vendor, invalid |
| `value` | switches, numbers, lists, addresses, kinds of VPN |
| `secret` | flaws of a password, comparison |
| `side` | what all keys, or all variables, say together: weakest values, first places, order of slots |
| `slots` | connection profiles, from the caller or from `NetworkConfiguration` |
| `rules` | judges one entry after the other |
| `audit` | names, connection, password, facts, comparison of versions |
| `finding` | codes, messages, results |

Both families go through the same rules. Every list is read twice for its settings: first to collect what depends on other entries, such as whether TLS is in use, then to judge each entry.

## Decisions

**Typed entries, no JSON reader.** A station has its settings in memory, and an operator's tool has a parser already. Names and values are `&str`, since OCPP is JSON and so valid UTF-8.

**The weaker reading counts.** A switch that cannot be read counts as its weaker value, and a second entry never hides a weak first one. An unknown security profile counts below 0, since it could be anything.

**A key that the station does not know is not a key without a value.** The first counts as not supplied. For a switch that allows something, this means that the station cannot do it. For the security profile, it means 0 in OCPP 1.6.

**Weak protection must not count more than none.** `wss://` with profile 0 or 1 lowers the profile's finding to Medium and gets one of its own: the messages are encrypted for those who only listen, but the profile does not ask for a check of the certificate.

**A private network helps a password, but nothing else.** With profile 1 in a VPN, a password still tells the stations apart; the whitepaper has this use in mind. With profile 0, one weak device in the network can act as every station. With profile 2 and `ws://`, the settings contradict each other.

**Who can do it decides the severity.** Whoever acts as the central system of a station can start charging anyway, so an unchecked remote start is Info. Somebody at the station with an unknown card costs the operator energy, so that is Medium, not High. Charging without any card is High.

**Known customers offline: no finding.** It is the usual choice, and turning it off leaves customers without a car in the morning. Only a cache that never forgets is Low.

**Fallback.** A station that has TLS and a plain connection in its order gives the plain one to everybody who can block the other. The recommended change of a connection has exactly this state for a short time. It is still reported, as the README says, because a station that stays in it looks fine from the outside.

**Slots that the order does not name** are not judged. In doubt, for example if one member of the order cannot be read, all of them are.

**One place for each fact.** The security profile stands in `SecurityCtrlr` and in the connection profiles. If both agree, only the connection profile is reported.

**Facts that no setting shows** are asked in `Setup`. Silence about signed firmware would look like a good result, so it gives an Info.

**Secrets.** Several findings compare the password. They say only that two values are equal, which the finding has to say. `secret::same` looks at all bytes, but is not guaranteed to be constant in time; the README explains why that is enough here. Case is ignored: for hexadecimal digits it means nothing, and for an identity it adds nothing.

**Similar names.** One letter more, less, changed, or two swapped. Longer distances would hit names of vendors. A similar name is not judged, since the station does not follow it either.

## Severities next to other crates

- `embedded-sec-mqtt-policy` and `embedded-sec-opcua-endpoint-policy` judge the same question, whether a connection is encrypted and both sides are proven. This crate can say more, since the profiles are fixed.
- Nothing is shared with them by a dependency.

## Alternatives that were not taken

- A `Result` for values that cannot be read: one of them must not hide the others.
- High for charging while offline: nearly every station would have a High, and the one for its connection would not stand out.
- A list of settings of known vendors: it would age quickly and needs documents that are often not public.
- Limits for current: they depend on the installation, and a check of settings must not be taken for a protection.
