# Specification: embedded-sec-snmpd-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-67 |

## Problem

The owner of a device or gateway wants to know what its net-snmp agent allows:
who may read, who may write, from which addresses, with which protocol version
and security level, and which commands the agent runs. `snmpd.conf` is easy to
misread. `rwcommunity NAME` without a source is open to everybody, `rouser NAME`
does not ask for encryption, access through `com2sec`, `group`, `access` and
`view` is spread over four lines, and a wrong line is skipped while the agent
runs on.

Input: the bytes of `snmpd.conf`, or of the persistent file that the agent
writes. The caller says which. Output: typed findings with stable codes,
severities and line numbers.

## Non-goals

- Network access, file access, following includes, changing a configuration.
- Trying communities or passphrases, or judging how good they are, apart from a
  short list of published community names.
- Agents other than net-snmp (`mini_snmpd`, BusyBox-based or vendor agents).
- `snmptrapd.conf`, `snmp.conf`, the command line of snmpd.
- Known vulnerabilities of a net-snmp version.

## Evidence of gap

Checked 2026-12-23: crates.io API queries `snmpd.conf` (no hit), `snmpd`,
`net-snmp`, `snmp config`, `snmp audit`, `snmp`, `vacm`; GitHub searches for
`snmpd.conf` in Rust (no hit) and `snmpd conf audit`. Crates were judged by name
and description, and licences by the crates.io record. `no_std` support was not
checked, since none of them reads this file. Nothing was built. Negative search
results are not proof of absence.

| Candidate | Version, licence | What it does | Missing |
|---|---|---|---|
| [`snmpify`](https://crates.io/crates/snmpify) | 0.2.0, MIT | SNMP library | does not read `snmpd.conf` |
| [`snmp-min`](https://crates.io/crates/snmp-min) | 0.1.0, MIT | small SNMP codec | the same |
| [`snmp_rust_agent`](https://crates.io/crates/snmp_rust_agent) | 0.5.0, MIT OR Apache-2.0 | agent with a configuration of its own | the same |
| [`snmp-parser`](https://crates.io/crates/snmp-parser) | 0.11.0, MIT/Apache-2.0 | packet parser | the same |
| [`async-snmp`](https://crates.io/crates/async-snmp) | 0.20.0, MIT OR Apache-2.0 | client and agent with VACM | the same |
| `embedded-sec-snmp-metadata` (this repository) | 0.1.0 | judges packets | does not read the configuration |
| [snmp-config-security-auditor](https://github.com/bx1mdhz/snmp-config-security-auditor) | GitHub only, licence not checked | closest: Python tool with web page and score for `snmpd.conf`; redacts | judged by its README; not a library, needs Python |

Decision: **CREATE**. The gap is a library without `std` that reads the file as
the agent does, follows the access chain, says what it cannot judge, and repeats
nothing from the input.

## Sources

net-snmp, tag **v5.9.5.2**, commit `319bbd0bb36547992c0e1302fef278c6f49d0c80`
(BSD-style licences; `COPYING` read in part). Read, not copied or translated:
`snmplib/read_config.c`, `default_store.c`, `snmpusm.c`, `vacm.c`, `snmp_api.c`,
`snmp_transport.c`, `snmp_parse_args.c`, `snmp_enum.c`; `snmplib/transports/`
(`snmpUDPDomain.c`, `snmpUDPIPv6Domain.c`, `snmpUnixDomain.c`, the base files for
IP); `agent/snmpd.c`, `agent_read_config.c`, `snmp_agent.c`, `agent_trap.c`,
`snmp_perl.c`; `agent/mibgroup/` (`mibII/vacm_conf.c`, `agent/extend.c`,
`agentx/agentx_config.c`, `ucd-snmp/pass.c`, `dlmod.c`, `proxy.c`,
`smux/smux.c`); the manual pages `snmpd.conf(5)`, `snmp_config(5)` and
`snmpd.examples(5)`; `EXAMPLE.conf.def`, `NEWS`, `FAQ`.

Published community names: `public` and `private`. `snmpd.examples(5)` of the
same version calls them "the commonly-expected read and write community strings",
and the `FAQ` shows both. The list is short on purpose: a longer one would look
like a check for guessable names, which this is not. The agent compares exactly,
with letter case, and so does the crate.

Advice to use SNMPv3 with encryption:
[CISA, Reducing the Risk of SNMP Abuse](https://www.cisa.gov/news-events/alerts/2017/06/05/reducing-risk-snmp-abuse).

## Syntax (net-snmp 5.9.5.2)

| Case | snmpd | This crate |
|---|---|---|
| Line | split at line feed, any length, no continuation; trailing white space removed | the same |
| NUL byte | cuts the line, the next line is appended to it | finding; the line is read up to the byte |
| Comment | `#` at the start of a line or of a word | the same |
| Keyword | any letter case; may be quoted; `=` is not a separator | the same |
| Words of most lines | separated by white space; `"` and `'` only at the start of a word; `\x` is `x` everywhere | the same |
| Words of `view`, `access`, `setaccess`, trap sinks | separated by blank and tab; no quotation marks, escapes or comments | the same |
| `view ... # comment` | the comment is read as a mask, and the line is refused | finding |
| Quote not closed | the word goes on to the end of the line | the same, and a finding |
| Wrong line | logged and skipped, the agent runs on | finding |
| `[snmp]`, `[snmpd]` | alone on a line: switches the section for the rest of the file; followed by a keyword: for this line only | the same |
| `[other]` | refused, the section stays as it was | finding |
| `includeDir`, `includeFile`, `includeSearch` | read at their place, only if the first letter is a small `i` | finding |
| `include` | refused as ambiguous | finding |

## Access

- **Community lines.** `rocommunity`, `rwcommunity` (IPv4), `rocommunity6`,
  `rwcommunity6` (IPv6), `authcommunity` (IPv4, IPv6, Unix socket). A missing source
  is `default`, everybody. A missing OID is the whole tree. Versions 1 and 2c, level
  noAuthNoPriv.
- **Source.** `default`; an address with an optional prefix length or mask; a host
  name, resolved when the agent starts; `!` in front denies. Bits outside of the mask
  make the line refused. `0.0.0.0` without a mask matches nobody.
- **First match.** The first entry whose community and source match decides.
- **Chain.** community → security name (`com2sec`) → group (`group`) → views
  (`access`, `setaccess`, `authaccess`) → OIDs (`view`).
- **Users.** `rouser`, `rwuser`, `authuser`, `authgroup`: without a level, `auth`
  (authNoPriv) is enough. The agent makes a group `grp` and the first 28 characters of
  the name, with `_` for everything that is not a letter or digit.
- **Levels.** An access entry for `noauth` also admits messages with more
  protection. Entries for `auth` or `priv` never admit a community.
- **View.** The longest matching subtree decides. A view without lines gives no
  access; `none` is only a name of this kind. Every short line for reading only uses it
  as its view for writing, so a `view none included` line opens them all. `_all_` and
  `_none_` are built in and can be extended.
- **Changed entries.** `access` always makes a new entry. `setaccess`, `authaccess`, and
  short `auth...` lines with other types than `read` or `read,write` first look for an
  earlier entry of the group that admits the given model and level, and write into it.
  Its model and level stay, and they can be weaker.
- **Made names.** For the N-th short line, snmpd uses the security name `commN`, the
  group `grpcommN` and the view `viewCommN` or `viewUSMN`. N counts all of these lines.
  Lines of the owner can refer to them. The crate marks such lines.
- **Words read twice.** snmpd puts the words of a short line into new lines and reads
  those. A quoted word with blanks falls apart there.
- **Lengths.** `group` cuts names to 32 characters; `com2sec` and `access` refuse longer
  ones.
- **Nothing configured.** The agent answers nobody.

The crate is not an exact simulation. It reports an access if some path of lines opens
it, and does not take into account that an earlier entry, a context, an excluded
subtree or a disabled version may close it. Each of these gives a finding of its own or
is a stated limit. So it can report too much, and by design not too little.

## Users and secrets

- `createUser NAME [TYPE PASSPHRASE [TYPE [PASSPHRASE]]]`; keys with `-m`, `-l`. Types
  may be cut short (`M` is MD5). `default` is MD5 and DES in a normal build. Without a
  second passphrase the first one is used for both. Fewer than 8 characters are
  refused.
- It belongs in the persistent file, where the agent replaces it by `usmUser` with
  keys.

## Other parts of the agent

- `agentaddress`: several lines are joined; entries separated by commas; without one,
  UDP port 161 on all IPv4 addresses.
- `master agentx`, `agentXSocket`, `agentXPerms`: AgentX has no login.
- `exec`, `sh`, `extend` and relatives run commands on requests. The `extend` MIB is
  read-only by default since 5.9; before, whoever may write could change commands.
- `trapsink` and relatives send a community in clear text. In `trapsess` and `proxy`, the
  option `-Y` and long options hold a configuration line of their own.
- `setEvent`, `cron`, `at` and `repeat` let the agent write a value itself. `override`
  answers with a fixed value. `quit yes` ends the agent after its start.

## Public API (sketch)

```rust,ignore
pub fn audit<const N: usize>(text: &[u8], input: Input) -> Findings<N>;

enum Input { Config, Persistent }
struct Finding { severity, kind, line, related, count }
```

There is no public parsed configuration.

## Finding codes

The README has the table with severities and conditions. It is the reference.

## Invariants

- No panic on any input, no recursion, no allocation.
- One pass over the text, and further walks for the access chain. The walks share a
  budget that is paid before each walk. If it is used up, there is a High finding.
- No output contains text from the input.
- `len + dropped` is the number of findings.
- Whatever is not understood in a judged line has a finding.

## Resource limits

See the README. Estimates, not measurements.

## Error model

No error type. Whatever cannot be read is a finding.

## Dependencies / features

None at runtime. `alloc` and `std` exist per repository skeleton and change
nothing. Dev: `proptest = "1"`. Fuzz: `libfuzzer-sys = "0.4"`.

## Licensing rationale

Own code, written from the behaviour described above. Keywords are facts.
MIT OR Apache-2.0.

## Threat model

- Hostile text: bounded, no panic, nothing of it is echoed.
- Leakage: communities, user names, passphrases, keys, addresses, paths, commands. What
  remains visible: which kinds of lines the file has and where, and that a community is
  one of two published names.
- A wrong "fine": known gaps are listed in the README.

## Acceptance cases

Every finding present and absent, the rows of the syntax table, open sources in several
spellings, chains with each link missing, levels and models, both inputs, output
searched for values of the input, no panic on arbitrary bytes.

## Validation status

NOT_RUN.
