# Design

## Structure

| Module | Task |
|---|---|
| `input` | what the caller supplies: files, version, roots of file systems |
| `text` | encodings, line ends, misleading characters, long lines |
| `exports` | splits `exports` into paths, default options and clients |
| `client` | forms of clients, networks as integers, how many machines they mean |
| `options` | lists of options, groups by flavour, versions, contradictions |
| `path` | escapes, comparison of paths, what a directory is for |
| `conf` | `nfs.conf`, and its judgement |
| `audit` | puts all together, judges shares, compares them |
| `item`, `finding` | names, codes, messages, results |

## Decisions

**The weaker reading counts.** The manuals leave open what happens to contradictions, unknown options and damaged brackets. The crate reports them and judges with what opens the share. An option that protects and has a wrong value does not count.

**Lists on top of each other.** The defaults of a line are read first, then the options of the client. Within one list, two options that exclude each other are a contradiction; between the lists, the client wins. Options before the first `sec=` of a client also change the flavours that came from the defaults. Not every version does that, as `NFS-SEC-IN-DEFAULTS` says. So a weaker option counts for these flavours, but one that protects does not take a weaker one back, and gives a contradiction.

**One finding for everybody, in every spelling.** Two networks of length 1 are as good as `*`, so every IPv4 length below 8 and every IPv6 length below 16 counts as everybody, unless the network is private or link-local. For names, a pattern needs a fixed domain at its end, since `*` also fits dots and since whoever owns an address chooses its name in the reverse zone. The limit of two parts for a domain is a rule of thumb, with an exception for endings such as `co.uk`, which follow a simple rule.

**Large public networks.** A sum over all networks of a line is not computed. Instead, a public network larger than /16, or /32 for IPv6, is High by itself if it is writable. Whoever wants to cover all addresses with smaller ones needs tens of thousands of them, and each has a Medium.

**Proof lowers every finding about reach by one step.** Else `*.example.com` with Kerberos would count more than `*` with Kerberos.

**A client that is not understood** counts as everybody if a program that reads it halfway could do so: quotes around `*`, a list with `*`, a length below 8, the address 0.

**`sys` is Medium for a writable share.** It is the default of nearly every server, so a careful owner will see this Medium. It is still true that one untrusted machine in the network can act as any user but root. Low would hide this next to details; High would make every usual share look broken.

**A stated version is needed for protection.** `xprtsec` and `sign_fh` protect only from a certain version on. Without a stated version, they get an Info and do not count.

**Files and settings that an old version ignores.** Files that the stated version does not read are reported and not judged. `rootdir` before 2.4.1 is the same. Without a version, both are judged, and for `rootdir` the directory that gives away more counts.

**`rootdir` has at most 256 bytes.** It is read again for every share. Without a limit, the work would grow with the square of the input.

**The subtree.** Whether a directory is the root of a file system is not in the texts. The caller can state it; else there is one finding for each share, which says what to check. `mountpoint` lowers it to Info only: a directory can also be mounted with `--bind`, and is then a mount point, but not the root of a file system.

**No setting for a firewall.** It would lead to lower severities for texts that are as open as before.

**Root rights by reach.** `no_root_squash` for one address is what a board with an NFS root needs, so it is Medium there and High for a writable network.

**Comparisons are bounded.** 64 shares and 96 clients are kept. The rest is judged by itself, and `NFS-NOT-COMPARED` names the first one.

## Severities next to other crates

- `embedded-sec-smb-config-audit` judges guests that may write as High; the same holds here for everybody.
- `embedded-sec-fstab-audit` judges `sys` without TLS on the side of the client as Medium. A writable share has the same severity here. Low ports and Kerberos without encryption are Low in both.

## Alternatives that were not taken

- A `Result` for broken lines: one bad line must not hide the others.
- Refusing a line with an unknown option: a typing error would then hide `rw` for everybody.
- A list of all public domains with two parts, such as `co.uk`: too large for a small device.
