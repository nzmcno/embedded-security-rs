# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of an `fstab` with protections by mount point, writable system partitions, bind mounts, order of lines, tmpfs, kernel interfaces, FAT, dm-verity, NFS, SMB, sshfs, 9P and passwords, fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- After the independent review: `remount,bind` clears what it does not repeat; a bind mount takes options only from a mount that is there by then, and is judged like its original if that is removable or remote; upper layers likewise; `nosuid=recursive`, `ro=vfs` count only for util-linux and systemd; old form `PROGRAM#SOURCE` for FUSE; unknown FUSE programs have a finding; `mode` of devtmpfs; passwords in `user=NAME:PASSWORD` and `key=` of eCryptfs; long paths cost more of the work budget; `verity.oncorruption=ignore` and unprotected NFS are High for system directories.
