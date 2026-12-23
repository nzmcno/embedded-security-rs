# Design

## Structure

| Module | Task |
|---|---|
| `text` | lines, sections and words, split as snmpd does it |
| `keyword` | the keywords of net-snmp 5.9.5.2 and what they mean here |
| `vacm` | access lines, brought into one form; sources, OIDs, masks |
| `users` | keys of users, arguments of `trapsess` and `proxy` |
| `server` | addresses, AgentX values, switches |
| `report` | goes through the lines and follows chains |
| `finding` | results |

## One form for access lines

snmpd turns `rouser` or `rocommunity` into `group`, `access` and `view` entries. `vacm::parse` does the same: a line gives a community, a member of a group, a grant to a group, a view, or several of these. So `report` has one way to follow a chain, and mixtures work, for example a `com2sec` name in a `rwuser -s v2c` line.

## Walks instead of tables

The number of lines has no limit, and there is no heap. Each question ("which grants has this group?") is a walk over the text. All walks share a budget of 8,000,000 bytes, paid before the walk starts. If it is used up, walks are empty, findings that say that something is missing are held back, and `SNMPD-WORK-LIMIT` (High) appears.

A chain is judged at the line where the requester comes in: `com2sec` for communities, `group` or `rouser` for users. `related` names the access line. A `group` line with the model `any` is judged for both.

Three effects of snmpd need more than one line:

- `setaccess` and relatives can change an earlier entry. `Audit::widened` takes the lowest level and the widest model of the earlier entries that fit.
- A line for reading only names the view `none` for writing. What `none` covers is computed once and kept.
- Names that snmpd makes itself (`comm1` and others) count the lines of all files. They are marked, not followed, and nothing is called missing or without access because of them.

## Decisions

- **Report too much, not too little.** First match, contexts, exclusions and disabled versions can only close an access. They are findings or stated limits, not reasons for silence.
- **No access, or unknown.** `SNMPD-NO-ACCESS` appears only if every part of the text was evaluated.
- **Unclear lines are judged and marked.** `SNMPD-NOT-JUDGED` stands next to the best reading of the line.
- **Two inputs.** In the persistent file, keys are where they belong. The caller knows which file it is; guessing would be wrong for a damaged one.
- **No scan for text that looks like a secret.** Findings cannot hold text, so there is nothing to redact.
- **Two published names.** They are in the manual page. A longer list would be a word list.

## Severities compared

- Reading by a community is Medium with any source, since the community is visible on the way. Writing is High, also with a source, since a forged packet is enough. On loopback each is one step lower.
- A user without authentication is High for reading as well: unlike a community, nothing at all has to be known but the name.
- An access line without members is Medium, a member without access is Low. The first waits for a name that may come from another file; the second gives nothing.
- MD5 and DES are Medium, a missing `priv` is Low: the first concerns keys that exist, the second only what the agent accepts at least.
- `embedded-sec-snmp-metadata` rates communities the same way (Medium, High for a known name). It rates a packet without authentication as Medium, since the packet may be refused. Here the configuration accepts it, so it is High.
- What cannot be evaluated at all (`includeDir`, stored rules, NUL, UTF-16, work limit) is High.
- Commands are Medium regardless of who has access, because access may come from another file.
- A value that the agent writes itself (`setEvent`, `cron`) is Medium like a command: it changes the device without a request. `override` is Low, since it changes only what is shown. `quit yes` is Medium: the monitoring gets no answer.

## Alternatives not chosen

- An exact simulation for a given address, community and OID: `snmpget` against a test agent does this better.
- A parsed configuration in the API: it would hold every secret of the file.
