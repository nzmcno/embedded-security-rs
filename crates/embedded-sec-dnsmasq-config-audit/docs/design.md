# Design

## Structure

| Module | Task |
|---|---|
| `text` | lines, quotes, escapes, lists, numbers, addresses, without a copy |
| `options` | table of all options: form, repetition, first known version; which option needs which other one |
| `reader` | goes through the texts, reports syntax and names, remembers the first place of each option |
| `policy` | what the caller knows; whether an interface or address is outside, inside or unknown |
| `exposure` | who gets an answer from DNS, DHCP, router advertisements and TFTP |
| `dns` | rebinding, DNSSEC, upstream servers, fixed answers |
| `dhcp` | relays, lease queries, options for clients |
| `tftp` | which files TFTP hands out |
| `system` | programs, rights, logs, further files |
| `finding` | results |

## Decisions

- **No parsed configuration in the API.** It would hold names and addresses. The caller gets findings.
- **The caller names the outside interfaces.** Nothing in the text tells `eth0` as uplink from `eth0` as inner network. Unnamed interfaces are reported as unknown.
- **The texts are read again for each question** instead of being stored. Only exceptions (`except-interface` and similar) are kept, because they can follow later. This costs time, not memory; such files are short, except for long lists of blocked names.
- **One table for all options**, also for those that are not judged. Only so can an unknown option be told from an irrelevant one.
- **Every value of a repeated option is judged**, since the manual does not say which one counts. DNS counts as off only if every `port` is 0.
- **A line without a value never counts as protection.** It limits nothing, but the manual does not say whether it still switches `local-service` off. The worse case is assumed.
- **Missing options are judged**, since the open settings are the defaults. An empty file is not clean.
- **An outside pattern and an `interface` line are compared by overlap.** The narrower of the two is then compared with the exceptions. An exception has to cover it completely.
- **`except-interface` does not excuse a listed address**, because manual and changelog contradict each other.
- **Lines that occur in thousands** (`server`, `address`) are reported once with a count.
- **TFTP as root has one finding**, with or without `tftp-secure`, so that adding this option never makes the result look worse.

## Alternatives not chosen

- Extending `embedded-sec-openwrt-config-audit`: it reads UCI files with sections; the options have other names and defaults there.
- Using `dnsmasq-conf`: version 0.0.0, no repository named, no audit.
- Evaluating tags: whether a client gets a tag depends on the client.
- Guessing outside interfaces from names such as `wan` or `ppp0`: a wrong guess would be silent.
