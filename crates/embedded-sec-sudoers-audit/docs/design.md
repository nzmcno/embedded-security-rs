# Design

## Structure

| Module | Task |
|---|---|
| `text` | words, labels, settings and lines of a sudoers file, without a copy; short copies without escapes |
| `alias` | table of aliases; going through lists that contain them |
| `command` | one command of a rule: path, arguments, checksum |
| `path` | wildcards; directories that are writable, decide about rights or hold secrets |
| `programs` | table of programs, and what each gives with these arguments |
| `variables` | lists of environment variables |
| `settings` | table of the options of `Defaults` |
| `secret` | guess whether a text holds a secret |
| `judge` | severity by user, run-as user and password; findings that are reported once |
| `include` | order of the texts |
| `defaults` | global settings that count, and findings about settings |
| `rules` | the two passes over the lines; findings about rules |
| `sudoers` | the audit of sudoers files as a whole |
| `doas` | words, grammar and rules of `doas.conf` |
| `policy`, `finding` | what the caller knows; results |

## Decisions

- **No parsed rules in the API.** They would hold names and paths. The caller gets findings.
- **Two passes.** sudo allows an alias before its definition, and the last global `Defaults` counts for every rule. The first pass collects both, the second one judges. Both read the lines with the same code, and settings are matched by their number.
- **Aliases are stored as places in the text** and read again where they are used. A stack of 16 levels replaces recursion. An alias that is already on the stack is reported and skipped. A budget in bytes limits the work, since aliases that name each other twice grow with every level.
- **One severity for full rights.** `Grant` computes it from who, as whom and which password. `ALL`, a shell, a writable program, a chosen root directory and a chosen environment all use it.
- **A refusal is always reported**, not only after `ALL`: links, copies and other programs lead around it in most rules. The severity stays Medium, since the rule in front of it has a finding of its own.
- **A later rule cancels a refusal if it can.** Two plain names that differ are two users. Everything else, such as a group, may hold the same person. An allowed command with other fixed arguments does not cancel.
- **Unknown programs are Low.** Most rules on devices name scripts of the maker. A higher severity would hide the rules that surely open root. The README says that Low is no judgement here.
- **`NOEXEC` and `INTERCEPT` do not count**, since the first one works only with dynamically linked programs and the second one was not checked in detail.
- **The text before an error is judged.** Since 1.9.3, sudo drops the line, so a finding there can be one too many. A High finding for the line stands beside it. Global settings of such a line do not count for the rules, since they could hide an earlier one that weakens a protection.
- **Parts that stay in force are judged again.** `SETENV`, `CHROOT` and `(ALL, !root)` hold for later commands, which can need no password. The finding comes a second time only if it is more serious.
- **A harmless name counts only in the usual directories.** Elsewhere it can be a script of the maker, and an unknown program is Low.
- **Every program is asked for by its worst fit.** A wildcard in a name is compared with the whole table.
- **sudo-rs is a program of its own**, not a version: other options, other defaults, other syntax.
- **doas has its own reader.** Quotes, escapes, comments and keywords differ from sudo in nearly every detail. Only the judgement is shared.

## Alternatives not chosen

- The parser of sudo-rs: not public, needs std, and refuses what the original sudo accepts.
- Expanding aliases into lists: needs memory that depends on the text.
- A callback for unknown programs: useful later, but the caller can look at the lines of the findings.
- Matching rules for one user and one command, like `sudo -l`: this would decide about a person, which is not the task.
