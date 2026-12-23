# Design

## Structure

| Module | Task |
|---|---|
| `text` | words with quotes and escapes, read without a copy |
| `reader` | statements, comments, line numbers, misleading characters |
| `file` | tables: kinds of sections and names of options for each file |
| `document` | sections, repeated names, values, yes and no |
| `ports` | IP version, protocols and ports of firewall rules |
| `wireless`, `firewall`, `dropbear`, `uhttpd`, `dhcp`, `rpcd` | judgement of one file each |
| `policy` | what the caller knows |
| `finding` | results |

## Decisions

- **No public parser.** It would hand out keys and passwords. The caller gets findings.
- **Sections are places in the text.** A section entry holds its line, name and start. Options are found by reading the section again. This costs time and saves a table of options, which would need another capacity.
- **One function knows quotes** (`text::step`). The end of a word and its content cannot disagree.
- **`Finding::option` is `&'static str`** from the tables, so text of the input cannot get there by mistake.
- **`dyn Report`** keeps the judging code independent of the number of findings. `Silent` drops findings when a section is read again, `Marked` adds `inactive`.
- **Unclear is not off.** `Flag` has four states. Each use says what an unclear value means there.
- **The firewall follows the source of firewall4** in what makes a section void, because a void section is the most surprising mistake in this file. The table `FORMS` says which values make a section void. The first `defaults` section is different: firewall4 uses it without a check and ends.
- **Rules are compared only if both sides are certain.** An earlier rule counts if it has no option except zone, IP version, protocol and port. In both rules these options must be given once and not empty, and every line of the file must be readable (`Entry::is_certain`): somebody may delete a rule that is called useless. Then a covered rule gets one finding and is not judged further, since it has no effect.
- **Rules for all zones are judged first.** firewall4 puts them before the rules of single zones.
- **Limited senders lower a severity to Low, never to nothing.**
- **An empty policy or target is judged as `accept`**: firewall4 looks for the first word that starts with the value. It is not known whether an empty value reaches it.

## Alternatives not chosen

- `ucifer`: GPL-3.0-or-later. `uci_rs`: needs `std`, copies all values, stops at the first error, and its lexer does not end for a text that stops after `package`.
- Reading all files together: it would allow a judgement such as "SSH with a password and open to the outside", but needs a model of `network` too. `Policy` and `depends_on_firewall` cover the part that matters most.
- `upnpd` and `snmpd`: left out to keep the first version complete.
