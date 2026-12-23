# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of the text of `smb.conf` (Samba) and `ksmbd.conf` (ksmbd), with a policy for program, version, interfaces and firewall; tables of the settings of Samba 4.25 and ksmbd-tools 3.5.7; 98 finding codes; fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- Independent static review before release. Samba: `guest ok` without `map to guest` is as serious as with it; `guest only` alone opens a share; `invalid users` keeps no guest out; defaults behind a share do not count for it (`SMB-GLOBAL-LATE`); lists end at `;`; `FAIL` and wildcards in `hosts allow`; `SMB-HOSTS-TWICE` replaces `SMB-HOSTS-IGNORED`; blanks count in names of shares; blanks behind a backslash. ksmbd: lists of users do not count for guests; `read only` in `[global]` beats `writable` in a share; settings with other blanks are ignored. Both: values in quotes are unclear.
