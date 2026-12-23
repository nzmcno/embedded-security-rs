# Changelog

## 0.1.0 — unreleased

- Initial experimental source: service and socket units with drop-in files by the manual pages of systemd 263, commands followed through prefixes, wrappers, BusyBox applets and `sh -c`, addresses of sockets, state of 30 protections, text that looks like a secret, findings without text of the files, fuzz target. The rules for commands were taken from `embedded-sec-init-service-audit`. After an independent static review: unusual line ends and broken sections can no longer hide a command or show a protection as "on", `SUA-EXCEPTION`, `IPCNamespacePath`, `ImportCredential`. Not compiled, tests not run, hardware compatibility unverified.
- Programs that change user, rights, limits or namespaces are followed: `runuser`, `sudo`, `doas`, `su-exec`, `gosu`, `s6-setuidgid`, `s6-envuidgid`, `s6-applyuidgid`, `setpriv`, `capsh`, `unshare`, `nsenter`, `switch_root`, `flock`, `prlimit`, `choom`, `uclampset`, and `ip netns exec` and `ip vrf exec`. `su` is read with all its options.
- Changed results: an unknown option of any such program is `SUA-UNCLEAR`; `firejail`, `systemd-run`, `run0`, `sg` and `newgrp` are always `SUA-UNCLEAR`; `su USER FILE` is a script and no longer a shell; calls that only change a running process, such as `ionice -p`, give nothing; long options with the value in the next word are followed.
- After an independent static review of this change: `su USER sh` and `su USER telnetd` are followed as in toybox, `su -- - USER` starts a shell, `switch_root -h` is followed, a variable that can be `exec` for `ip` is `SUA-UNCLEAR`, four more options of `sudo`. `su $X` is `SUA-UNCLEAR` too.
- `SUA-ROOT` says "is started as root", because the command may change the user.
