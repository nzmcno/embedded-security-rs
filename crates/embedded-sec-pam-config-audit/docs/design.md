# Design

Nothing described here has been compiled or executed.

## Structure

| Module | Task |
|---|---|
| `text` | rules, words, brackets, numbers, paths, characters, without a copy |
| `control` | control words and lists: the action for each of the 32 results |
| `modules` | table of modules; what a line can return |
| `files` | texts by path, which one counts, budget for reading |
| `stack` | puts the lines of one type together with all includes |
| `judge` | follows a stack; ways without a check; limits of attempts |
| `lines`, `options` | problems of single lines, once per text |
| `services` | which texts are services; missing types; `other` |
| `policy`, `finding` | what the caller knows; results |

## Decisions

- **No parsed configuration in the API.** It would hold names, paths and secrets.
- **A line is judged once, a stack once per service.** Services that share a line share the finding, with a count.
- **A role for each module**, not a list of its return values: always yes, usually yes without a proof, silent, always no, check, condition, unknown. From this follow the usual result and all others that are possible. Every check and condition can return every error.
- **The usual result is the one for somebody without a proof**: checks and conditions fail, `pam_faillock preauth` and `pam_securetty` say yes, `pam_env` is silent.
- **An unknown module** can return everything. Its usual result is a failure, so it never makes a stack look open by itself; a success or silence that leads to a yes gives `PAM-STACK-UNKNOWN`.
- **Included text that is missing** can do everything, also jump over later lines or end the stack. After it, every state is possible, so nothing is called closed or undecided. With `with_all_files` the file does not exist, and the line fails, as in Linux-PAM. If a supplied text could not be judged, the crate does not claim that a file is missing.
- **A cycle** becomes a line that fails, at the first repetition. Linux-PAM goes round until 16 files are open and fails then. The lines on the way are repeated there, which this crate does not follow; the finding is High.
- **`account` counts less than `auth`**, because it stands behind it. `pam_access` and `pam_time` do not check the dates of the account, so a stack with nothing else is reported as open (Medium).

- **An included text is judged a second time, alone**, unless its name is a known service. Only whether it is open is kept (`PAM-INCLUDED-OPEN`). Its lines have their findings already, and an open part of a stack is normal if a check stands around it.
- **Old readers are not copied.** Before 1.6.0, long lines are split and lines after a blank one are joined. What these versions read then is not judged, so the finding is High.

## The judgement of a stack

A state is one of four: undecided, yes, doubtful (a result that is no success was marked `ok`), no. Only "yes" at the end lets somebody in.

**Every action leads forward.** `ok`, `bad`, `ignore` and `reset` go to the next entry, a jump skips entries, `done` and `die` go behind the last entry of the substack. So the entries are already in the right order, and one pass is enough to know every state that can occur before each entry. No single way is followed, and the work grows with entries × results × states, not with the number of ways. With 64 entries, 32 results and 4 states (8 with a flag) this is at most 16,384 steps for one pass.

The judgement has three parts:

1. **`run`**: one exact walk with the usual results. If it ends with "yes", the stack is open (`PAM-STACK-OPEN`), and the entry that made the state a "yes" is the place.
2. **`flow`**: forward, all results. For each entry the set of states that can occur, separately for ways on which a check has succeeded (the flag) and for the others.
3. **`wins`**: backwards, usual results only. For each entry the states from which the stack ends with "yes" although everything from here on fails.

If `run` does not end with "yes", the crate looks at each entry for a step from a state that does not win to one that does, without the flag. The result that makes this step decides the finding: a success of a check is right, a condition, an error, silence or an unknown module is reported.

### Why no way is missed

Take any way to a "yes" on which no check has succeeded. Its first state, "undecided" before the first entry, does not win, because `run` does not end with "yes". Its last state, "yes" at the end, wins. So somewhere on this way there is a step from a state that does not win to one that does. This step has no flag, and its state is in the set of `flow`, since that contains every state of every way. The crate looks at all entries, states and results, so it sees the step and reports its entry. A way can have several such steps; each one is reported.

For `reset`, the state goes back to the one before the substack, of which `flow` knows only a set. A state wins there only if **all** states of the set win. The set is never smaller than the truth, so `wins` never claims too much, and the argument above holds. If only some of them win, the entry with `reset` is reported (`PAM-STACK-OPEN` or `PAM-STACK-ERROR`), possibly without a real way.

### Where a way can be missed

- **A wrong role in the table.** If a module that is classed as a check says yes without one, nothing is reported. The same holds for options that the crate does not know. For most checks silence (`ignore`) is only assumed with one of these options: `ignore_unknown_user`, `ignore_authinfo_unavail`, `ignore_root`, `localifdown`, `minimum_uid=`, `nullok`; for `pam_krb5` in `account` and for `pam_pkcs11` always. Settings of the same kind in `krb5.conf` are not seen.
- **`incomplete`** is left out of the possible results. A program that uses it asks again.
- **The second pass.** Linux-PAM runs the `auth` stack again to set credentials, with the results of the first pass, and a jump counts as `ok` then. This pass does not decide who gets in and is not followed.
- **Entries that were not given.** They are reported as such, not judged. In `run` they count as a failure, and a jump over them as a jump over one line.
- **A stack over a limit** is not judged. `PAM-LIMIT` says so.
- **After a finding of `run`** the other ways are not listed. They show after the first repair.

### Limits of attempts

Two more passes with fewer results use the same `flow`:

- **Locked account, right password**: `pam_faillock` and `pam_tally` refuse, checks may succeed. The flag means that a password was right. "Yes" with the flag at the end gives `PAM-ATTEMPTS-SKIPPED`.
- **Wrong password**: every check fails. The flag is set by a failed password check and taken away by an entry that counts. The flag at the end gives `PAM-ATTEMPTS-UNCOUNTED`. `pam_tally` counts before the check, so nothing is said if it stands first.

Conditions can have both results in these passes. Errors of modules are left out.

## Modules classed without their source

By documentation: `pam_sss`, `pam_krb5`, `pam_ldap`, `pam_winbind`, `pam_cap`, `pam_fprintd`, `pam_pwquality`, `pam_systemd`, `pam_systemd_home`, `pam_lastlog2`, `pam_google_authenticator`, `pam_u2f`, `pam_yubico`.

By summaries of public documentation that a web search gave (reviewer-88, 2026-12-23), so less sure:

- `pam_apparmor`, `pam_elogind`, `pam_wtmpdb`: only `session`.
- `pam_gnome_keyring`: says yes in `auth` without a check. It has no `account`; the table does not say so, which gives no `PAM-MODULE-STACK`.
- `pam_kwallet5`: often silent, never a check. The table takes the more careful "usually yes".
- `pam_mysql`: a check in `auth` and `account`.
- `pam_oath`, `pam_p11`, `pam_pwdfile`, `pam_ssh_agent_auth`: a check in `auth`. Nothing was found about `account`; it is unknown there, for `pam_pwdfile` "usually yes".
- `pam_pkcs11`: a check that can be silent without a card.
- `pam_radius_auth`: a check in `auth`, silent with `localifdown`. Nothing was found about the result in `account`, so "usually yes".
- `pam_script`: unknown, because its script decides.

**From general knowledge only**: `pam_ck_connector` (only `session`), `pam_passwdqc` (only `password`).

## Severities

They follow the siblings where the situation is the same:

- A login that nobody can use is High, as in `embedded-sec-sshd-config-audit`.
- Hash schemes and rounds as in `embedded-sec-account-file-audit`. `nullok` is Medium, not High, since the text does not show whether an account has an empty password.
- Programs in places where every user can write, missing includes and misleading characters as in `embedded-sec-lighttpd-config-audit`. No limit of attempts is Medium here and Info there: lighttpd has none to switch on.
- More than 100 failures, as in `embedded-sec-auth-throttle`.
- `PAM-STACK-UNKNOWN` is Medium, not High: the module may be a good check.
- Services of login screens are Medium at most. Distributions install them with `pam_permit`, also if nobody uses the automatic login.
