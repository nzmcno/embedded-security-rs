# Design

## Structure

| Module | Task |
|---|---|
| `text` | encodings, misleading characters, secrets, protections in comments |
| `xml` | elements, comments and errors, on top of `xmlparser` |
| `value` | values and texts with their references, comments and CDATA |
| `item` | table of elements, attributes and limits, and where they belong |
| `walk` | which elements have a meaning at their place |
| `rule` | for whom a rule is, what it is about, which one wins |
| `address` | where the bus listens, and places where every user can write |
| `audit` | the judgement, with all severities |
| `input`, `finding` | public types |

Each text is read twice. The first time only the denies are collected, because an allow can stand in front of the deny that it lifts, for example in a mandatory policy. Nothing else is kept but a few facts about the bus. All values are pieces of the input.

## Decisions

- **An unknown attribute is dropped, not the rule.** dbus-broker does the same, and the rule then meets more. `<allow send_destnation="..." send_type="method_call"/>` is judged as an allow for every service. dbus-daemon may refuse the file; the finding about the attribute covers that.
- **An unknown value does not make a rule harmless.** `send_type="call"` counts as no limit.
- **An attribute without a meaning next to the others is dropped, not the rule.** `<allow own="*" eavesdrop="true"/>` is an allow for every name in dbus-broker 37, and `send_destination_prefix` is unknown there, so `send_destination` next to it holds. What dbus-daemon does is not known. Combinations that dbus-broker ignores as a whole stay `DBP-RULE-CONFLICT`.
- **An unclear policy is judged as if for everybody**, and as if it came last.
- **Unknown and misplaced elements are left out with all that is inside**, with one finding for the outermost one.
- **After an error in the XML nothing more is read.** The bus cannot do it either. What stands before the error is judged, since the owner will repair the file.
- **Entities are replaced while a value is read.** `own="&#42;"` is `own="*"` without a buffer. Entities from a DTD are not followed. They cannot hide anything, because every unknown one is a finding.
- **Prefixes belong to the name.** `x:deny` is an unknown element, not a `deny`.
- **A general deny is not compared.** `<deny own="*"/>` is there to have exceptions.
- **An exception for one user is no finding.** `DBP-DENY-LIFTED` needs an allow for the same users or for more of them. Otherwise the recommended pattern would be reported. `at_console` counts as for more, since its rules win over those for users and groups.
- **What must be allowed again for a deny to count as lifted** is the usual method call. An allow that leaves out broadcasts, messages with file descriptors or the name of an error still lifts it. For a deny that names one of these itself, that is what counts.
- **The caller states the kind of bus.** On a session bus all programs belong to one user, so wide rules are normal there. `<type>` alone could be wrong; if it differs, there is a finding.
- **Names of files are used only for includes and for the order.** For an include, an absolute path must be the same. That gives a finding too many rather than one too few. Files of one directory have no order. Those of two directories have the one of the includes, so a deny in `/etc/dbus-1/system.d` behind an allow in `/usr/share/dbus-1/system.d` is no finding.

## Severities

| Subject | Severity | Reason |
|---|---|---|
| any name or call for everybody | High | every local program can act as a service or use services that rely on the bus |
| the same for one user | one step lower | that user is a part of the system, but a fault in it reaches further than necessary |
| no destination | Medium | needs a second service with the same interface. High for `Properties`, and if only a path or member is named: then nearly every service is met |
| prefix with one part | High | `org` and `com` cover nearly every service, which is close to no destination. With an interface, path or member it is Medium, like a prefix with two parts |
| whole service open for everybody | Info | the manual shows this pattern. The service may check its callers; these files do not tell |
| eavesdropping | High | passwords and keys can be in messages. Without effect with dbus-broker, but the file does not say which bus is used |
| deny lifted | Medium | a protection that is written down and has no effect |
| deny by interface | Info | only with dbus-broker, only for services that accept calls without an interface; the usual main file has such a deny |
| `at_console` | Low | what it means depends on the system. The rules inside have their own findings |

Compared with other crates of this repository:

- An abstract socket is Low as in `embedded-sec-systemd-unit-audit`.
- TCP is judged harder than there (Low for all addresses): the manual of D-Bus calls it insecure, there is no encryption, and `EXTERNAL` cannot prove the user over it. `embedded-sec-smb-config-audit` has High for a server that is reachable from outside. Loopback is Medium: every local user can connect.
- Anonymous clients are High as in `embedded-sec-mosquitto-config-audit`, but here also for a bus without TCP, where that crate has Low. The rules of D-Bus go by users, and the manual says that anonymous clients should never be allowed on the well-known buses.
- A bus that stays root is Medium, like services that run as root in `embedded-sec-swupdate-config-audit` and `embedded-sec-init-service-audit`.
- An include that was not supplied is Medium as in `embedded-sec-swupdate-config-audit`. The crates for Mosquitto, Samba and snmpd have High. There, one text is judged; here the caller can supply the files, and the usual main file has several includes.
- Programs and configuration in `/tmp` are High as in the crates for systemd and init.
- A secret is Medium, as in the crate for systemd, since every user can usually read these files and nothing in them needs one.
- Text that was not evaluated is High, an unknown name or a misleading character Medium, as in all of them.

## Alternatives not chosen

- An own reader for XML: `xmlparser` fits, and its gaps are closed with little code.
- `lamco-dbus-tools`: see the specification.
- Answering "may user U send message M": needs groups and the names on the bus. The two buses also differ in it.
- A finding for a missing `deny own="*"` or `deny send_type="method_call"`: what no rule allows is denied, so nothing is open without them. dbus-broker 37 does it in its source, dbus-daemon according to `lamco-dbus-tools`. The manual does not say it.
- Resolving which allow lifts a deny only together with others: needs sets of messages. Listed as a limitation.
