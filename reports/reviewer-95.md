# reviewer-95 — nfs-exports-audit, package of agent-96

Date: 2026-12-23. First independent review of `crates/embedded-sec-nfs-exports-audit`. Method: reading and tracing by hand.
**Nothing was compiled or run**: no cargo, rustc, rustfmt, tests, examples or scripts of the repository, no state-changing git.

| Compile errors | Wrong tests | Compiles (estimate, not a compilation result) |
|---|---|---|
| 0 found | 0 found; some expected severities changed with the rules below | about 88 % |

| Tests (counted by text search) | Unit | Integration | of these property | Doc | Fuzz targets |
|---|---|---|---|---|---|
| before | 42 | 46 | 5 | 1 | 1 |
| now | 46 | 52 | 5 | 1 | 1 |

90 codes, as before. Directories in `src/path.rs`: 57 instead of 28. Sections of `nfs.conf`: 15 instead of 14.

Sources: manual pages of nfs-utils at man7.org and in several Debian editions, change logs 1.2.7 to 3.2.1 searched by topic, Red Hat
bug 1359042 and the post it links to, docs.kernel.org, entries of the NVD. No source file of nfs-utils, the kernel, BusyBox or
nfs-ganesha was opened. The change logs are commit messages, a few of which quote single source lines or compiler warnings; nothing
was taken from them. No code, comment or table was copied.

## Fixed

Line numbers are those after the change, in `crates/embedded-sec-nfs-exports-audit`.

| Place | Error | Fix |
|---|---|---|
| `src/options.rs:473` | **too mild:** `-sec=sys,rw` with `(ro)` counted as read-only, although some versions may ignore `ro` there | stays writable, Medium contradiction. That this direction fails too is an inference from the bug, not a documented fact |
| `src/options.rs:284`, `:507` | **too mild:** `anonuid=nobody`, `anonuid=` were not taken as a possible root | count as root, besides the wrong value |
| `src/client.rs:291`, `src/audit.rs:637` | **too mild (Medium):** writable `"*"`, `*,10.0.0.5`, `0/0`, `0.0.0.0`, mask `0.0.0.255` | High |
| `src/client.rs:112`, `src/audit.rs:604` | **too mild (Medium):** writable public networks such as `/8`, of which a few cover all addresses | High above /16, IPv6 above /32. A sum over networks is not needed then |
| `src/client.rs:423` | **too mild:** `*.co.uk` counted as a fixed domain | open, by a rule for 12 second parts in front of a country |
| `src/path.rs:159`, `:224`, `:244` | **no finding or too mild:** containers, packages, databases, keys and state of services below `/var/lib`, `/var/backups`, `/efi`, `/ostree`; `/home/<name>`; `.ssh`, `.gnupg` | 29 more directories; a home counts as data; key directories count as system |
| `src/client.rs:269` | no finding: `*.lan(rw) *.guest.lan(ro)`, where the first pattern wins | `NFS-CLIENT-COVERED` |
| `src/audit.rs:604` ff. | too severe: a pattern with Kerberos counted more than `*` with Kerberos | proven clients: one step lower, as for everybody |
| `src/conf.rs:115` | false alarm: `[nfsdcld]` was an unknown section | added |
| `src/audit.rs:185`, `:215` | wrong: `rootdir` was applied for every version; it exists since 2.4.1 | not applied before; without a version, the worse directory counts |
| `src/input.rs:152`, `src/audit.rs:66` | wrong: `/usr/etc` before 2.7.1 and `nfs.conf` before 2.1.1 were judged | reported, not judged |
| `src/conf.rs:462` | wrong: `vers4=n` with `vers4.2=y` had no finding for 2.8.1 and 2.8.2, where all of version 4 can be off | `NFS-NO-VERSION-4`, also without a version |
| `src/conf.rs:293` | `::0` in `host` did not count as every address | every spelling |
| `src/conf.rs:21` | **work:** `rootdir` could have 1 MiB and was read again for each of some 100,000 shares | at most 256 bytes |
| `README.md` | wrong advice: supply an included file behind this one, also if later lines override it | depends on where the line stands |
| `README.md`, specification | several default lists were called undocumented; exports(5) allows them, only their combination is open | corrected; CVE-2025-12801 and CVE-2011-2500 are named as limits |

New tests: `restrictions_behind_a_flavour_of_the_defaults`, `unclear_and_perhaps_everybody`, `networks_of_many_owners` (unit and
integration), `all_addresses_in_several_spellings`, `forms_of_clients_with_kerberos`, `unclear_clients`,
`version_4_off_and_a_minor_one_on`, `directory_before_all_paths_by_version`, `a_version_without_settings`; more cases in others.

Expected values that changed on purpose: patterns and large networks with Kerberos in `forms_of_clients` (one step lower),
`/home/user` (now Low `NFS-PATH-SYSTEM` as well), `anonuid=nobody` (may be root).

## Checked, no error

| Subject | Result |
|---|---|
| Compiling under Rust 1.81, all of `src`, `tests`, `examples`, `fuzz` | no error found |
| Blank before the bracket, `#`, continued lines, quotes, octal escapes, `-` defaults, options behind `sec=` | as documented, or reported as open |
| Order of clients: host, network, pattern, netgroup, everybody; the first on the line within one kind | right |
| First versions of `sync`, `no_subtree_check`, `pnfs`, `security_label`, `xprtsec`, `reexport`, `sign_fh`, `read_io`; UDP and version 2 | as in the change logs |
| Networks, masks with holes, `/0` in every spelling, IPv4 within IPv6, bits behind the length | right |
| Severities of `NFS-ROOT`, `NFS-SEC-SYS`, `NFS-CROSSMNT`, nested shares, limits of 64 and 96 | consistent |
| Panics and endless loops | none found; every step of the reader takes input |
| Text of the input in an output | none found |

## Open

| Subject | Why |
|---|---|
| A second list of defaults is added to the first | too mild if it replaces the first one in reality; there is a Medium finding |
| `#` inside of a word ends the line | the rest is not judged; Medium finding |
| `????????` and similar patterns count as `NFS-PATTERN` | seldom |
| Other public endings and domains of dynamic DNS count as fixed | the full list is too large |
| An earlier network or pattern on another line or in another file; `/32` as host or network | not documented |
| Escapes in names of clients; directories of single products such as `/data` | not evaluated |
| `insecure` may differ between flavours since 1.2.9 | judged for all flavours together, which can be too severe |
| `registry/` and `tasks/` may still name the old test counts | not my assignment |

## Not checked

The searches on crates.io in the specification, sizes and stack use on a device, the kernel's side of each option, and any behaviour of
the running programs. The steps are in `docs/validation.md`.
