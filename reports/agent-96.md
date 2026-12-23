# Report agent-96 — nfs-exports-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No repository scripts and no
state-changing git commands. Only owned paths were written, with the write and edit tools, apart from `cp` for the
licence files. The shell was used for reading, for requests to public web sites with a generic client name, and for text
checks (codes, line lengths, counts). Temporary files are in the scratch folder: downloaded pages, their text, and a list
of the codes, which the shell wrote by redirection.

## Decision

| Capability | Decision | Output |
|---|---|---|
| nfs-exports-audit (P2) | CREATE `embedded-sec-nfs-exports-audit` | crate, `specifications/nfs-exports-audit.md`, `tasks/nfs-exports-audit.md` |

No crate of the repository judges `/etc/exports` or `nfs.conf`. On crates.io, nine queries gave servers, clients and
message formats. `nfswolf` 1.3.1 (Apache-2.0) is a program that tests over the network and has no library. The others were
judged by their descriptions. A negative search is not proof of absence.

## Licences

- The source of nfs-utils, the kernel, BusyBox and nfs-ganesha was not opened. Manuals, change logs, documentation of the
  kernel, RFCs, the NFS-HOWTO and one Red Hat bug were read.
- A search engine's summary quoted one line of nfs-utils about a bracket without an end. Nothing is based on it.
- Red Hat's documentation refused the requests (403) and was not read.

## Choices

- What the manuals leave open gives a finding, and the weaker reading counts.
- `sys` on a writable share is Medium, so nearly every usual share has one Medium. None has a High.
- `xprtsec` and `sign_fh` count only with a stated version that knows them.
- Whether a directory is the root of a file system is asked from the caller. The finding says how to check it.
- There is no setting for a firewall.
- `no_acl` is in none of the manuals that were read. It is accepted without a judgement.

## Static self-review

The expected values of the tests were traced by hand against the source, and the source was read for compile errors.
A search shows that each of the 90 codes occurs in an expected result and in the README. Fixed on the way:

1. Options of a client before its first `sec=` changed only the last flavour of the defaults, so `rw` could be missed.
2. A client that repeated a flavour of the defaults lost its `rw` in the model.
3. `::/64` and similar IPv6 networks, which contain the form of every IPv4 address, counted as usual networks.
4. A comparison of `Option<&[u8]>` with an array and a borrow of `share` would not have compiled.
5. Five values in the redaction test had runs of characters that also occur in codes.
6. A property test kept 8192 findings on the stack; now 4096.

## Not checked, assumptions

- Compilation, tests, formatting, clippy, fuzzing, stack use, any target.
- A real server. `docs/validation.md` lists the open questions, among them contradictions, several lists of defaults,
  unknown options and damaged brackets.
- First versions come from the change logs of nfs-utils. Distributions may have moved options into older versions.
- RFC 8881 was fetched and not used. Change logs and RFCs were searched for topics, not read as a whole.
- Patterns such as `*.co.uk` and several networks that together cover much are listed as limitations.

No undisclosed weakness of an upstream project was noticed.
