# Changelog

## 0.1.0 — unreleased

- Initial experimental source: `inittab` in the form of BusyBox init, `inetd.conf`, commands followed through wrappers, BusyBox applets, `start-stop-daemon` and `sh -c`, findings without text of the files, fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- Programs that change user, rights, limits or namespaces are followed: `runuser`, `sudo`, `doas`, `su-exec`, `gosu`, `s6-setuidgid`, `s6-envuidgid`, `s6-applyuidgid`, `setpriv`, `capsh`, `unshare`, `nsenter`, `switch_root`, `flock`, `prlimit`, `choom`, `uclampset`, and `ip netns exec` and `ip vrf exec`. `su` is read with all its options.
- Changed results: an unknown option of any such program is `ISA-UNCLEAR`; `firejail`, `systemd-run`, `run0`, `sg` and `newgrp` are always `ISA-UNCLEAR`; `su USER FILE` is a script and no longer a shell at the console; calls that only change a running process, such as `ionice -p`, give nothing; long options with the value in the next word are followed.
- After an independent static review of this change: `su USER sh` and `su USER telnetd` are followed as in toybox, `su -- - USER` starts a shell, `switch_root -h` is followed, a variable that can be `exec` for `ip` is `ISA-UNCLEAR`, four more options of `sudo`.
- `ISA-ROOT` says "is started as root", because the command may change the user.
