# Design

## Structure

| Module | Task |
|---|---|
| `text` | tokens, strings, numbers, addresses, without a copy |
| `value` | expressions: single values, lists, keys; whether a variable is in them |
| `condition` | what a condition looks at, when two are the same or exclude each other, which URLs one surely covers |
| `options` | table of modules and options: module, scope, form, first and last known version |
| `include` | which text an `include` means |
| `reader` | goes through the texts, reports syntax and names, fills `config` |
| `config` | settings with their conditions; what holds in a condition with `=`, `:=` and `+=` |
| `policy` | what the caller knows; whether an address is outside, inside or unknown |
| `modules` | which modules are loaded, in which order |
| `listen` | sockets, who reaches them, TLS or a redirect to it |
| `tls` | versions, ciphers, client certificates, Strict-Transport-Security |
| `access` | password rules, refused paths, and whether they guard a service |
| `handlers` | status pages, WebDAV, directories, programs, backends |
| `server` | rights, parsing, limits, logs |
| `finding` | results |

## Decisions

- **No parsed configuration in the API.** It would hold names, paths and secrets. The caller gets findings.
- **Settings are stored as places in the text.** A value is read again whenever it is needed. This keeps the memory fixed, whatever the length of a list.
- **Contexts are a table with parents**, as in lighttpd: the same condition in the same place is one context. An `else` is the opposite of the condition before it.
- **`+=` is followed as a chain of ranges of statements**: those of the own context, then those of the outer one up to that point of the text.
- **Loaded, or perhaps loaded.** If an include is missing or a line cannot be read, more modules can be loaded than the text shows. Protections then still need their module in the text. Dangers are judged as if the module were there.
- **A guard has to be certain.** A rule counts for a service only if every request for it surely meets the condition. A later condition that perhaps applies takes the guard away unless it has a rule of its own.
- **For a danger, doubt counts the other way.** Programs in another condition matter for a WebDAV share unless the condition is surely for another path, or for a host name or socket with other directories. If it is not certain that they count, the severity is one step lower. Silence would hide a danger, and the full severity would claim too much.
- **Writing and running a file are two requests.** They share the path. The scheme, the method, headers and the address of the client can differ, so these never separate a share from the programs. The host and the socket can differ, too, and by default all of them serve the same `server.document-root`. They separate only if the text shows that the share has a directory of its own. The same holds for an empty list that switches the programs off for one host.
- **What a client can choose does not protect.** If every client is trusted as a proxy, this holds for the address and for the scheme. The whole configuration is judged that way, also if the trust stands in a condition. Strict-Transport-Security is the exception: it protects the client that gets it, and nobody lies about the scheme to lose it.
- **One address is one socket.** The first block opens it and sets TLS. For the other options, the conditions of all its blocks are met, except for a block after an `else`. Two blocks count as different sockets only if both addresses can be read.
- **Regular expressions are not evaluated.** Only those that lighttpd itself turns into a plain comparison, a plain start after `^`, and the endings `($|/)` and `(/|$)` are followed.
- **The sockets are judged one by one**, since a socket for HTTPS does not close the one for HTTP.
- **Defaults are judged**, so an empty text gives findings.
- **An unknown version is judged like the oldest one.** Options that older versions lack are Info then, not Medium, since nothing says that the version is old.
- **After a syntax error**, reading goes on with the next line, and braces are still counted. lighttpd would not start, but the other findings help all the same.

## Alternatives not chosen

- A full evaluator with variables: it needs memory for joined strings. Most variables name directories, whose exact value rarely decides a finding.
- Extending `embedded-sec-openwrt-config-audit`: it reads UCI files, and `uhttpd` has other options.
- Trusting any condition on the address: `0.0.0.0/0` would count as a limit.
