# Report agent-85: open points of lighttpd-config-audit

Date: 2026-12-23. Work on the section "Open" of `reports/reviewer-79.md` for `crates/embedded-sec-lighttpd-config-audit`. Nothing was compiled, run or tested. No state-changing git commands. Files of the repository were changed with the edit and write tools only. Changed: the crate, `specifications/lighttpd-config-audit.md`, this report.

**This part was written after the review and has not been reviewed independently.**

*Note of the coordinator: point 5 (`ssl.acme-tls-1` and client certificates) is not part of the committed change. The coordinator took it out of the code and of this report until it is settled, and adapted the counts.*

**Method.** Reading of lighttpd 1.4.85 and older releases, downloaded with the client name `crate-research/1.0`. The files are named in the crate's `THIRD_PARTY_NOTICES.md`. No code or text was copied. Expected results were traced by hand.

## Result for each point

| Point | Result | Codes |
|---|---|---|
| 5 | still open, see the note above | none |
| 1 | corrected | `LTD-UPLOAD-RUNS`: also other conditions, one severity lower if in doubt |
| 2 | corrected | `LTD-DIR-LISTING`: Medium for a socket block, a scheme, and a condition that everything fits |
| 3 | right, corrected | `LTD-HTTP-PLAIN`, `LTD-HSTS-*`, `LTD-BASIC-*`, `LTD-CLIENT-CHOSEN` instead of trust in the scheme |
| 6 | right, corrected | one socket for each address |
| 4 | corrected | `LTD-TLS-CERT`, Medium, also for such a block |
| 7 | left as a documented limitation | none |
| 8 | corrected | fewer findings that are one too many |
| 9 | calculated again by hand, still estimates | none |

## Facts and reasons

- **1.** Writing a file and running it are two requests. They share path, host name and socket, so only these separate a share from programs. A condition on scheme, method, header or client never does. Conditions are apart if their paths start differently, if one is the opposite of the other, if they name two hosts (without the port), or if they are for two known addresses.
- **3.** Every way in which `mod_extforward` learns an address can also change the scheme: `X-Forwarded-Proto` next to a header with addresses, `proto` in `Forwarded`, version 2 of the PROXY protocol. So no condition on the scheme counts if every client is trusted. An empty `extforward.headers` in a condition is not followed. `LTD-FORWARD-ALL` keeps its severities.
- **6.** `network.c` opens an address for the first block that names it. TLS comes from that block. The conditions of both blocks are met, so a guard or a program in one counts for the other.
- **4.** Seven releases from 1.4.50 to 1.4.85 refuse to start if a socket block with TLS has another `ssl.*` option than `ssl.engine` and no `ssl.pemfile` of its own. The crate sees this for judged options only.
- **7.** What `HIGH` contains depends on the TLS library and its version. A finding would be a guess.
- **8.** The two lists are replaced one by one. An empty `url.access-allow` in the refusing condition now switches earlier lists off. The other way round, one that cannot be read now counts as if it had entries, which takes the guard away.

## Static self-review

Every changed source file and the changed tests were read again as a whole. Found and corrected:

1. Programs in a second block for the same address counted as uncertain. They are certain, so High.

No older finding got a lower severity. There is no way to silence findings.

## Tests, counted by `#[test]`, not run

37 unit tests (2 new), 55 integration tests (7 new), 4 of them property tests; 1 documentation test, 1 fuzz target. `commands_of_a_block_replace_the_outer_ones` has a changed result: it now expects `LTD-TLS-CERT`, too. `limits_to_addresses` and `a_block_with_the_same_address_is_one_socket` have new cases. 92 finding codes, each in the README; two are tested by their kind.

## Not checked

- Anything with a running lighttpd. `docs/validation.md` has a new step for point 4.
- One directory reached by two paths or hosts, for `LTD-UPLOAD-RUNS`.
- Formatting (`rustfmt`) and lints. Sizes on a target.

Compile confidence: about 88 percent, an estimate from reading. Least certain: lifetimes of the closures in `src/listen.rs`.

The status `STATIC_REVIEWED` in the specification is for the state that reviewer-79 left. The registry needs the new test counts.
