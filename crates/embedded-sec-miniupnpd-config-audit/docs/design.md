# Design

```text
text ──> lines.rs    each line alone, collects the rules        text.rs, rules.rs, names.rs
     ──> service.rs  the settings; "only for themselves"        net.rs
     ──> access.rs   what the rules do together                 compare.rs
     ──> Findings
```

## Decisions

- **The reader copies the behaviour of the program,** not that of a person: pieces of 1023 bytes, the end at a zero byte, blanks at the end only removed before a line break, exact names. A line that looks right and is read differently is what the owner needs to know.
- **No list of settings is stored.** Each question reads the text again. This costs time, which is no problem for a file of a few kilobytes, and saves memory.
- **What is not stated counts as the worst case.** Without a version, `secure_mode` needs a line `yes` and no line `no`, since old versions look for the first and new ones for the second.
- **Rules are compared as sets.** Comparing pairs would miss two halves (`0.0.0.0/1` and `128.0.0.0/1`), ports that begin at 1, or a `deny` behind two `allow` that cover it together. `compare.rs` cuts blocks of requests and visits each part once, with the rule that decides it.
- **Masks are not turned into prefixes.** The program accepts masks with holes. One bit at a time can be split for any mask.
- **The limits are on the safe side.** What was visited is right even if the limit is reached. What was not visited gives `UPD-RULES-TOO-COMPLEX`, and then no rule is called useless.
- **The usual last rule is looked for first,** without cutting. So a long but simple list is not called open because of a limit.
- **Severity depends on who can be harmed.** If programs can open ports only for their own device, a missing end is Medium: a program that is already on a device could also connect outwards. If they can open ports for other devices, it is High. So `secure_mode` that is off, or may be, is High, too, also behind sound rules: these limit the ports, not who asks for whom.
- **Text filters protect nothing.** The asking program sends the text. Whether the filter works also depends on version and build. An `allow` with a text counts as open, a `deny` with a text does not count. If a version before 2.3.10 is stated, the text is left out, as the program does it.
- **Rules are read as the stated version reads them.** Before 2.3.10, an empty mask was `/0`, so `allow 1024-65535 192.168.1.0/ 1024-65535` opened everything. Without a version, a rule that only old versions accept counts if it allows something, and not if it denies something.
- **`UPD-DENY-PARTLY` leaves out the usual order.** An `allow` that lies completely inside a later `deny` is an exception that somebody wanted.
- **IPv6 is one note.** The rules do not reach it, and the file has only one switch for it.

## Alternatives not chosen

- Extending `embedded-sec-openwrt-config-audit`: it reads UCI files, from which a start script makes this file. Names, defaults and rules are others.
- Extending `embedded-sec-ssdp-observation`: it judges messages, not settings.
- Rounding masks to the next prefix: it would be wrong on one of the two sides.
- One finding per build option: the text does not say how the program was built, so one note is enough.
- Reading the command line, too: its form depends on the start script.
