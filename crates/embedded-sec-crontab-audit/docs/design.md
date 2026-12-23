# Design

## Structure

| Module | Task |
|---|---|
| `input`, `finding` | what the caller gives; results |
| `audit` | goes through the texts: names of files, characters, lines, `%`, findings that are reported once |
| `setting` | lines `NAME = value`, and what variables mean |
| `entry`, `schedule` | time, account and start of the command; the five time fields |
| `shell` | reads one command: words, redirections, texts in `$( )` |
| `judge` | goes through the commands of a line and follows programs that start others |
| `program` | tables of programs and their options |
| `download` | arguments of `curl`, `wget` and similar |
| `place` | writable places |
| `secret` | guess whether a text holds a secret |
| `access` | `cron.allow` and `cron.deny` |

## Decisions

- **The caller names the program.** The same line has other effects in Debian, cronie, BusyBox and dcron, and the text does not show which one reads it.
- **No parsed jobs in the API.** They would hold commands and accounts. The caller gets findings.
- **One buffer per line.** The line, its words without quotes, and nested texts share 3072 bytes. A word is a range. Nested texts such as that of `sh -c` are read from there again, with a stack of 8 instead of recursion. Words are written behind everything that is still to be read.
- **Every command counts.** Conditions are not evaluated, so `[ -x /tmp/a ] && /tmp/a` is found.
- **`cd` leaves a writable directory only if it is certain:** not in a group, a nested text, a pipe or behind `||`. `cd` into one always counts.
- **Unknown programs are Info, once per file.** Nearly every crontab starts some. A finding for each would hide the others. What cannot be followed is Medium for root instead.
- **Findings of a line are merged:** each kind once, with its highest severity.
- **A line that cannot be read is judged as far as possible**, since another cron program may accept it.
- **A download is remembered by a hash of its name**, to see that it is run later in the line. Two names with the same hash give a finding too many, not one too few.
- **An account in a crontab without a column for it** is recognised only for `root`, `nobody`, `www-data` and the account itself. Another name could be a program.
- **`perl -e` and similar are Low**, since usual packages have such lines. With a writable place in the code it is Medium.

## Alternatives not chosen

- A crate for times: they give the next date, not whether a line is misleading, and do not know the differences between cron programs.
- A full parser for the shell: much larger, and it would still not know the values of variables.
- A callback for unknown programs: useful later, but the caller can look at the lines.
- Reporting the danger of a writable output as High: it is Medium in the sibling crates, and since protected links in Linux it depends on the system.
