# Design

## Structure

| Module | Task |
|---|---|
| `text` | lines, words, numbers, topic filters, as the broker reads them |
| `options` | table of all options: scope, form, repetition, versions |
| `config` | goes through `mosquitto.conf`, assigns each option to the broker, a listener, a bridge or a plugin; final checks |
| `listener` | one listener: TLS, certificates, who may log in |
| `bridge` | one bridge: addresses, topics, TLS |
| `acl` | goes through the ACL file and judges each rule |
| `finding` | results |

## Decisions

- **No parsed configuration in the API.** It would hold passwords and names. The caller gets findings.
- **The version is an argument, not a guess.** Defaults, TLS rules and the reach of an option depend on it. `Version::Unknown` reports what differs, as severely as the worst of the three versions.
- **A table for all options**, also for those that are not judged. Only so can an unknown option be told from an irrelevant one. The names were compared with those in the three versions of `conf.c`.
- **Options are assigned while reading**, like the broker does it, since their order decides. The default listener is kept apart from the others, because the versions differ in when they open it and in which options it takes.
- **A refused line does not count.** The broker would not start with it, so there is no result to predict. A `listener` or `port` with a bad number still counts, since older versions read `1883/tcp` as 1883, and since the options after it would otherwise go to another listener.
- **Bridges and ACL rules are judged one by one** and not stored. Only listeners need a capacity, because `allow_anonymous` can follow at the end of the file.
- **The same effect has the same severity:** a missing ACL and a rule for `#`; a bridge without TLS and one that does not check the name of the other broker.
- **Findings that would repeat for each listener** and have one remedy are reported once with a count: missing ACL, connection limit, plugins. Open logins are reported per listener.

## Alternatives not chosen

- Extending `mercurio-server`: it needs `std` and is a whole broker; its ACL reader stops at the first error.
- Evaluating which user may do what: it needs the names from the input in memory, and plugins decide too.
- Checking the password file: a separate file with secrets. `mosquitto_passwd -U` converts plain text entries. Possible later.
- Checking `pattern` rules together with the names of clients: the names are not known.
