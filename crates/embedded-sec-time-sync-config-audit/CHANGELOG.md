# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of `chrony.conf`, `ntp.conf` (ntpd, NTPsec), `timesyncd.conf` and the arguments of the ntpd of BusyBox, and of key files; policy for program, version, clock, firewall and further files; 78 finding codes; fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- Changes after the independent static review:
  - New finding `TSC-START-OPEN` for `initstepslew` with servers.
  - `maxchange` and `tinker panic` count as a limit only up to one day, `maxchange` only if it begins within 100 updates.
  - `TSC-SOURCES-BLOCKED` also for `restrict source`, `notrust`, `ntpport`, and as Low for one address family. `TSC-QUERY-NETWORK` also for `restrict source`.
  - Sets of certificates (`certset`, `ntstrustedcerts` with a number) are judged.
  - Options of `refclock` are read. Clocks that only give pulses, and those with `noselect`, are no time sources.
  - `require trust` in the line of a source counts like `authselectmode mix`. `maxsources` outside `pool` has no effect.
  - Key types are known for each program by itself. AES keys of chrony need the exact length.
  - `log`, `automax`, `logconfig`, `pollskewlist` and `revoke` may stand without a value; `pidfile` is known for NTPsec; `logconfig=` and the unit μs are read.
