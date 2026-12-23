# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of `snmpd.conf` and of the persistent file of net-snmp 5.9.5.2, with access chains, sources, users, addresses, AgentX, commands and notifications, fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- Independent static review: users behind the model `any`, `setaccess` that changes earlier entries, the view `none`, names that snmpd makes or cuts, words that fall apart when read again, names with a short mask, `-Y` in sessions, `createUser` as snmpd accepts it. New codes `SNMPD-INTERNAL-WRITE`, `SNMPD-OVERRIDE`, `SNMPD-QUIT`.
