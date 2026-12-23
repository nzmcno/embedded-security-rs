//! File system types, and which options are known for them.

use crate::entry::{secret, Entry, Opt};
use crate::text::Text;

/// Types that are judged in the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    /// `auto`, a list of types, or a remount without a type.
    Open,
    /// Shows a part of another mount.
    Bind,
    Swap,
    Tmpfs,
    Ramfs,
    Devtmpfs,
    Devpts,
    Proc,
    Debugfs,
    Tracefs,
    Configfs,
    Usbfs,
    UsbFunction,
    /// Other interfaces of the kernel.
    Kernel,
    /// FAT and exFAT, without owners, setuid bits and device nodes.
    Fat,
    Ntfs,
    /// File systems of Linux on a local device.
    Disk,
    /// Images that cannot be written.
    ReadOnly,
    /// `iso9660` and `udf`.
    Optical,
    Overlay,
    Nfs,
    /// The type `nfs4`.
    Nfs4,
    Smb,
    /// The type `smb3`.
    Smb3,
    Sshfs,
    Fuse,
    NineP,
    /// Network file systems that are not judged.
    OtherNetwork,
    /// Directories of the host of a virtual machine.
    HostShare,
    Unknown,
}

static TYPES: [(&str, Family); 88] = [
    ("auto", Family::Open),
    ("swap", Family::Swap),
    ("tmpfs", Family::Tmpfs),
    ("ramfs", Family::Ramfs),
    ("devtmpfs", Family::Devtmpfs),
    ("devpts", Family::Devpts),
    ("proc", Family::Proc),
    ("debugfs", Family::Debugfs),
    ("tracefs", Family::Tracefs),
    ("configfs", Family::Configfs),
    ("usbfs", Family::Usbfs),
    ("usbdevfs", Family::Usbfs),
    ("functionfs", Family::UsbFunction),
    ("gadgetfs", Family::UsbFunction),
    ("sysfs", Family::Kernel),
    ("cgroup", Family::Kernel),
    ("cgroup2", Family::Kernel),
    ("securityfs", Family::Kernel),
    ("selinuxfs", Family::Kernel),
    ("smackfs", Family::Kernel),
    ("pstore", Family::Kernel),
    ("mqueue", Family::Kernel),
    ("hugetlbfs", Family::Kernel),
    ("fusectl", Family::Kernel),
    ("rpc_pipefs", Family::Kernel),
    ("nfsd", Family::Kernel),
    ("bpf", Family::Kernel),
    ("binfmt_misc", Family::Kernel),
    ("efivarfs", Family::Kernel),
    ("vfat", Family::Fat),
    ("msdos", Family::Fat),
    ("exfat", Family::Fat),
    ("ntfs", Family::Ntfs),
    ("ntfs3", Family::Ntfs),
    ("ntfs-3g", Family::Ntfs),
    ("ext2", Family::Disk),
    ("ext3", Family::Disk),
    ("ext4", Family::Disk),
    ("xfs", Family::Disk),
    ("btrfs", Family::Disk),
    ("f2fs", Family::Disk),
    ("jfs", Family::Disk),
    ("reiserfs", Family::Disk),
    ("nilfs2", Family::Disk),
    ("bcachefs", Family::Disk),
    ("minix", Family::Disk),
    ("hfsplus", Family::Disk),
    ("ubifs", Family::Disk),
    ("jffs2", Family::Disk),
    ("yaffs", Family::Disk),
    ("yaffs2", Family::Disk),
    ("squashfs", Family::ReadOnly),
    ("erofs", Family::ReadOnly),
    ("cramfs", Family::ReadOnly),
    ("romfs", Family::ReadOnly),
    ("iso9660", Family::Optical),
    ("udf", Family::Optical),
    ("overlay", Family::Overlay),
    ("overlayfs", Family::Overlay),
    ("nfs", Family::Nfs),
    ("nfs4", Family::Nfs4),
    ("cifs", Family::Smb),
    ("smb3", Family::Smb3),
    ("sshfs", Family::Sshfs),
    ("fuse.sshfs", Family::Sshfs),
    ("fuse", Family::Fuse),
    ("fuseblk", Family::Fuse),
    ("fuse.ntfs-3g", Family::Ntfs),
    ("fuse.ntfs", Family::Ntfs),
    ("9p", Family::NineP),
    ("smbfs", Family::OtherNetwork),
    ("ceph", Family::OtherNetwork),
    ("glusterfs", Family::OtherNetwork),
    ("fuse.glusterfs", Family::OtherNetwork),
    ("davfs", Family::OtherNetwork),
    ("curlftpfs", Family::OtherNetwork),
    ("fuse.curlftpfs", Family::OtherNetwork),
    ("s3fs", Family::OtherNetwork),
    ("fuse.s3fs", Family::OtherNetwork),
    ("rclone", Family::OtherNetwork),
    ("fuse.rclone", Family::OtherNetwork),
    ("afs", Family::OtherNetwork),
    ("coda", Family::OtherNetwork),
    ("ncpfs", Family::OtherNetwork),
    ("lustre", Family::OtherNetwork),
    ("virtiofs", Family::HostShare),
    ("vboxsf", Family::HostShare),
    ("fuse.vmhgfs-fuse", Family::HostShare),
];

impl Family {
    pub fn of(entry: &Entry<'_>) -> Self {
        if entry.is_swap() {
            return Self::Swap;
        }
        if entry.options.has(&["bind", "rbind"]) {
            return Self::Bind;
        }
        let kind = entry.kind;
        if kind.is_any(&["fuse", "fuseblk"]) {
            // `sshfs#HOST:` with the type `fuse` is an old form of `fuse.sshfs`.
            let (program, source) = entry.source.split_once(b'#');
            return TYPES
                .iter()
                .find(|(name, _)| {
                    let known = name.strip_prefix("fuse.");
                    source.is_some() && known.is_some_and(|known| program.is(known))
                })
                .map_or(Self::Fuse, |(_, family)| *family);
        }
        if kind.bytes().any(|byte| byte == b',') {
            return Self::Open;
        }
        if let Some((_, family)) = TYPES.iter().find(|(name, _)| kind.is(name)) {
            return *family;
        }
        if kind.starts_with("fuse.") || kind.starts_with("fuseblk.") {
            Self::Fuse
        } else if kind.is("none") && entry.options.has(&["remount"]) {
            Self::Open
        } else {
            Self::Unknown
        }
    }

    /// Whether files of users, programs and device nodes can be in it.
    pub const fn has_files(self) -> bool {
        !matches!(
            self,
            Self::Swap
                | Self::Devpts
                | Self::Proc
                | Self::Debugfs
                | Self::Tracefs
                | Self::Configfs
                | Self::Usbfs
                | Self::UsbFunction
                | Self::Kernel
        )
    }

    /// Whether another machine provides the content.
    pub const fn is_foreign(self) -> bool {
        matches!(
            self,
            Self::Nfs
                | Self::Nfs4
                | Self::Smb
                | Self::Smb3
                | Self::Sshfs
                | Self::NineP
                | Self::OtherNetwork
                | Self::HostShare
        )
    }

    pub const fn is_in_memory(self) -> bool {
        matches!(self, Self::Tmpfs | Self::Ramfs)
    }
}

/// What the crate knows about an option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Knowledge {
    /// Judged elsewhere, or without importance for security.
    Known,
    /// Can matter for security and is not judged.
    NotJudged,
    Unknown,
}

/// For every type.
static GENERIC: [&str; 54] = [
    "defaults", "ro", "rw", "suid", "nosuid", "dev", "nodev", "exec", "noexec", "user", "users",
    "nouser", "owner", "group", "auto", "noauto", "nofail", "_netdev", "async", "sync", "dirsync",
    "atime", "noatime", "diratime", "nodiratime", "relatime", "norelatime", "strictatime",
    "nostrictatime", "lazytime", "nolazytime", "iversion", "noiversion", "mand", "nomand",
    "silent", "loud", "nosymfollow", "remount", "bind", "rbind", "move", "shared", "rshared",
    "private", "rprivate", "slave", "rslave", "unbindable", "runbindable", "loop", "offset",
    "sizelimit", "comment",
];

/// Extensions of util-linux and systemd that are judged or harmless.
static EXTENSIONS: [&str; 33] = [
    "x-systemd.requires",
    "x-systemd.wants",
    "x-systemd.before",
    "x-systemd.after",
    "x-systemd.wanted-by",
    "x-systemd.required-by",
    "x-systemd.wants-mounts-for",
    "x-systemd.requires-mounts-for",
    "x-systemd.onfailure",
    "x-systemd.device-bound",
    "x-systemd.automount",
    "x-systemd.idle-timeout",
    "x-systemd.device-timeout",
    "x-systemd.mount-timeout",
    "x-systemd.makefs",
    "x-systemd.growfs",
    "x-systemd.pcrfs",
    "x-systemd.validatefs",
    "x-systemd.rw-only",
    "X-mount.auto-fstypes",
    "X-mount.mkdir",
    "x-mount.mkdir",
    "X-mount.mode",
    "X-mount.nocanonicalize",
    "X-mount.noloop",
    "X-mount.subdir",
    "verity.hashdevice",
    "verity.roothash",
    "verity.roothashfile",
    "verity.hashoffset",
    "verity.fecdevice",
    "verity.fecoffset",
    "verity.oncorruption",
];

/// Options of any type that matter and are not judged.
static NOT_JUDGED: [&str; 24] = [
    "context",
    "fscontext",
    "defcontext",
    "rootcontext",
    "X-mount.idmap",
    "X-mount.owner",
    "X-mount.group",
    "x-systemd.graceful-option",
    "sloppy",
    "helper",
    "uhelper",
    "userxattr",
    "test_dummy_encryption",
    "fault_injection",
    "user_subvol_rm_allowed",
    "backupuid",
    "backupgid",
    "setuids",
    "cifsacl",
    "modefromsid",
    "ssh_command",
    "password_stdin",
    "no_contain_symlinks",
    "transform_symlinks",
];

static SWAP: [&str; 3] = ["sw", "pri", "discard"];

static TMPFS: [&str; 24] = [
    "size", "nr_blocks", "nr_inodes", "noswap", "mode", "uid", "gid", "huge", "mpol", "inode32",
    "inode64", "quota", "usrquota", "grpquota", "usrquota_block_hardlimit",
    "usrquota_inode_hardlimit", "grpquota_block_hardlimit", "grpquota_inode_hardlimit",
    "casefold", "strict_encoding", "acl", "noacl", "user_xattr", "nouser_xattr",
];

/// Options for owners and rights of kernel interfaces.
static INTERFACE: [&str; 18] = [
    "mode", "uid", "gid", "ptmxmode", "newinstance", "max", "hidepid", "subset", "pidns",
    "devuid", "devgid", "devmode", "busuid", "busgid", "busmode", "listuid", "listgid",
    "listmode",
];

static USB_FUNCTION: [&str; 6] = ["mode", "rmode", "fmode", "uid", "gid", "no_disconnect"];

/// File systems with rights that the mount sets.
static MASKED: [&str; 41] = [
    "uid", "gid", "umask", "fmask", "dmask", "allow_utime", "codepage", "iocharset", "utf8", "nls",
    "uni_xlate", "shortname", "check", "nocase", "nonumtail", "usefree", "quiet", "showexec",
    "sys_immutable", "flush", "tz", "time_offset", "rodir", "dos1xfloppy", "discard", "nodiscard",
    "errors", "debug", "nfs", "fat", "nohidden", "hide_dot_files", "windows_names", "force",
    "sparse", "showmeta", "prealloc", "acl", "noacl", "permissions", "big_writes",
];

static OPTICAL: [&str; 20] = [
    "uid", "gid", "umask", "mode", "dmode", "norock", "nojoliet", "check", "map", "unhide",
    "block", "conv", "cruft", "session", "sbsector", "iocharset", "utf8", "undelete", "novrs",
    "nostrict",
];

/// From `ext4(5)`, `btrfs(5)` and the kernel documentation of xfs, f2fs and ubifs.
static DISK: [&str; 126] = [
    "acl", "noacl", "user_xattr", "nouser_xattr", "bsddf", "minixdf", "check", "nocheck", "debug",
    "errors", "grpid", "bsdgroups", "nogrpid", "sysvgroups", "grpquota", "usrquota", "prjquota",
    "quota", "noquota", "uquota", "gquota", "pquota", "nouid32", "oldalloc", "orlov", "resgid",
    "resuid", "sb", "norecovery", "noload", "data", "data_err", "barrier", "nobarrier", "commit",
    "jqfmt", "usrjquota", "grpjquota", "prjjquota", "journal_checksum", "nojournal_checksum",
    "journal_async_commit", "inode_readahead_blks", "stripe", "delalloc", "nodelalloc",
    "max_batch_time", "min_batch_time", "journal_ioprio", "auto_da_alloc", "noauto_da_alloc",
    "noinit_itable", "init_itable", "discard", "nodiscard", "block_validity",
    "noblock_validity", "dioread_lock", "dioread_nolock", "max_dir_size_kb", "i_version",
    "nombcache", "autodefrag", "noautodefrag", "compress", "compress-force", "datacow",
    "nodatacow", "datasum", "nodatasum", "degraded", "device", "flushoncommit",
    "noflushoncommit", "max_inline", "metadata_ratio", "space_cache", "nospace_cache", "ssd",
    "nossd", "ssd_spread", "subvol", "subvolid", "thread_pool", "treelog", "notreelog",
    "skip_balance", "background_gc", "gc_merge", "nogc_merge", "active_logs", "inline_xattr",
    "noinline_xattr", "inline_data", "noinline_data", "inline_dentry", "noinline_dentry",
    "flush_merge", "fastboot", "extent_cache", "noextent_cache", "mode", "alloc_mode",
    "fsync_mode", "checkpoint", "checkpoint_merge", "compress_algorithm", "compress_extension",
    "atgc", "inlinecrypt", "allocsize", "inode32", "inode64", "largeio", "nolargeio", "logbufs",
    "logbsize", "logdev", "noalign", "nouuid", "sunit", "swidth", "wsync", "bulk_read",
    "no_bulk_read", "chk_data_crc",
];

/// Options of ubifs that are judged as integrity.
static UBIFS: [&str; 5] = ["no_chk_data_crc", "compr", "auth_key", "auth_hash_name", "assert"];

static OVERLAY: [&str; 13] = [
    "lowerdir", "upperdir", "workdir", "index", "uuid", "nfs_export", "xino", "volatile",
    "fsync", "verity", "redirect_dir", "metacopy", "default_permissions",
];

static NFS: [&str; 66] = [
    "nfsvers", "vers", "minorversion", "v2", "v3", "v4", "v4.0", "v4.1", "v4.2", "soft",
    "softerr", "hard", "softreval", "nosoftreval", "intr", "nointr", "timeo", "retrans", "rsize",
    "wsize", "ac", "noac", "acregmin", "acregmax", "acdirmin", "acdirmax", "actimeo", "bg", "fg",
    "nconnect", "max_connect", "rdirplus", "nordirplus", "retry", "sec", "sharecache",
    "nosharecache", "resvport", "noresvport", "lookupcache", "fsc", "nofsc", "xprtsec",
    "noalignwrite", "proto", "udp", "tcp", "rdma", "port", "mountport", "mountproto",
    "mounthost", "mountvers", "namlen", "lock", "nolock", "cto", "nocto", "acl", "noacl",
    "local_lock", "clientaddr", "migration", "nomigration", "addr", "trunkdiscovery",
];

static SMB: [&str; 82] = [
    "username", "uid", "forceuid", "cruid", "gid", "forcegid", "idsfromsid", "port",
    "netbiosname", "servern", "file_mode", "dir_mode", "ip", "addr", "domain", "dom",
    "workgroup", "domainauto", "guest", "iocharset", "nosetuids", "perm", "noperm", "dynperm",
    "cache", "nostrictsync", "handlecache", "nohandlecache", "max_cached_dirs", "handletimeout",
    "rwpidforward", "mapchars", "nomapchars", "mapposix", "intr", "nointr", "hard", "soft",
    "noacl", "nocase", "ignorecase", "sec", "seal", "sign", "esize", "rdma", "resilienthandles",
    "noresilienthandles", "persistenthandles", "nopersistenthandles", "snapshot", "nobrl",
    "forcemandatorylock", "locallease", "nolease", "sfu", "mfsymlinks", "echo_interval",
    "serverino", "noserverino", "posix", "unix", "linux", "noposix", "nounix", "nolinux",
    "nouser_xattr", "nodfs", "nosharesock", "rsize", "wsize", "bsize", "max_credits", "fsc",
    "multiuser", "actimeo", "acregmax", "acdirmax", "multichannel", "max_channels",
    "closetimeo", "vers",
];

static FUSE: [&str; 26] = [
    "allow_other", "allow_root", "default_permissions", "rootmode", "user_id", "group_id",
    "blkdev", "blksize", "max_read", "fd", "fsname", "subtype", "auto_unmount", "kernel_cache",
    "auto_cache", "umask", "fmask", "dmask", "uid", "gid", "entry_timeout", "negative_timeout",
    "attr_timeout", "setuid", "drop_privileges", "nonempty",
];

/// Options of sshfs, and those of ssh that are judged or harmless, in lower case.
static SSHFS: [&str; 37] = [
    "port", "compression", "reconnect", "delay_connect", "sshfs_sync", "no_readahead",
    "sync_readdir", "workaround", "idmap", "uidfile", "gidfile", "nomap", "ssh_protocol",
    "sftp_server", "directport", "vsock", "passive", "disable_hardlink", "contain_symlinks",
    "follow_symlinks", "no_check_root", "dir_cache", "dcache_max_size", "dcache_timeout",
    "direct_io", "max_conns", "identityfile", "identitiesonly", "batchmode",
    "stricthostkeychecking", "userknownhostsfile", "globalknownhostsfile", "serveraliveinterval",
    "serveralivecountmax", "connecttimeout", "tcpkeepalive", "user",
];

static NINE_P: [&str; 23] = [
    "trans", "uname", "aname", "cache", "debug", "rfdno", "wfdno", "msize", "port", "noextend",
    "version", "dfltuid", "dfltgid", "afid", "nodevmap", "directio", "ignoreqv", "noxattr",
    "access", "cachetag", "negtimeout", "posixacl", "privport",
];

/// Judges how much is known about an option.
pub(crate) fn knowledge(family: Family, option: &Opt<'_>) -> Knowledge {
    let name = option.name;
    // `helper` and the like can matter whatever the type is.
    if name.is_any(&NOT_JUDGED) {
        return Knowledge::NotJudged;
    }
    if name.is_any(&["redirect_dir", "metacopy"]) && family == Family::Overlay {
        return if option.text().is_any(&["off", "nofollow"]) {
            Knowledge::Known
        } else {
            Knowledge::NotJudged
        };
    }
    let is_comment = name.starts_with("x-") || name.starts_with("X-");
    let is_extension = ["x-systemd.", "X-mount.", "x-mount."]
        .iter()
        .any(|prefix| name.starts_with(prefix));
    let is_known = name.is_any(&GENERIC)
        || name.is_any(&EXTENSIONS)
        || name.is_any(&["verity.fecroots", "verity.roothashsig"])
        || (is_comment && !is_extension)
        || secret(name).is_some()
        || is_known_for(family, name);
    if is_known {
        Knowledge::Known
    } else {
        Knowledge::Unknown
    }
}

fn is_known_for(family: Family, name: Text<'_>) -> bool {
    let is_disk = || name.is_any(&DISK) || name.is_any(&UBIFS);
    match family {
        Family::Bind | Family::HostShare | Family::OtherNetwork | Family::Unknown => false,
        Family::Swap => name.is_any(&SWAP),
        Family::Tmpfs | Family::Ramfs | Family::Devtmpfs => {
            // `mpol` can have a list of nodes with commas.
            name.is_any(&TMPFS) || name.is_all(|byte| byte.is_ascii_digit() || byte == b'-')
        }
        Family::Devpts
        | Family::Proc
        | Family::Debugfs
        | Family::Tracefs
        | Family::Configfs
        | Family::Usbfs => name.is_any(&INTERFACE),
        Family::UsbFunction => name.is_any(&USB_FUNCTION),
        // The finding about the type says that its options are not judged.
        Family::Kernel => true,
        Family::Fat => name.is_any(&MASKED),
        Family::Ntfs => name.is_any(&MASKED) || name.is_any(&FUSE),
        Family::Disk | Family::ReadOnly => is_disk(),
        Family::Optical => name.is_any(&OPTICAL),
        Family::Open => is_disk() || name.is_any(&MASKED) || name.is_any(&OPTICAL),
        Family::Overlay => name.is_any(&OVERLAY),
        Family::Nfs | Family::Nfs4 => name.is_any(&NFS),
        Family::Smb | Family::Smb3 => name.is_any(&SMB),
        Family::Fuse => name.is_any(&FUSE),
        Family::Sshfs => {
            name.is_any(&FUSE) || SSHFS.iter().any(|known| name.is_ignoring_case(known))
        }
        Family::NineP => name.is_any(&NINE_P),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{read, Content, Options};

    fn family(line: &str) -> Family {
        match read(line.as_bytes()) {
            Content::Entry(entry) => Family::of(&entry),
            _ => panic!("no entry"),
        }
    }

    #[test]
    fn types() {
        for (line, expected) in [
            ("a /b ext4", Family::Disk),
            ("a /b auto", Family::Open),
            ("a /b vfat,ext4", Family::Open),
            ("/a /b none bind", Family::Bind),
            ("/a /b ext4 rbind", Family::Bind),
            ("a /b none remount,ro", Family::Open),
            ("a /b none", Family::Unknown),
            ("a none swap", Family::Swap),
            ("a /b fuse.example", Family::Fuse),
            ("sshfs#a@b: /b fuse", Family::Sshfs),
            ("a@b: /b fuse.sshfs", Family::Sshfs),
            ("s3fs#a /b fuse", Family::OtherNetwork),
            ("a#b /c fuse", Family::Fuse),
            ("sshfs /b fuse", Family::Fuse),
            ("sshfs#a /b ext4", Family::Disk),
            ("a /b EXT4", Family::Unknown),
            ("a /b ext\\064", Family::Disk),
        ] {
            assert_eq!(family(line), expected, "{line}");
        }
    }

    #[test]
    fn every_type_is_found_once() {
        for (position, (name, _)) in TYPES.iter().enumerate() {
            let first = TYPES.iter().position(|(other, _)| other == name);
            assert_eq!(first, Some(position), "{name}");
        }
    }

    #[test]
    fn options() {
        for (family, option, expected) in [
            (Family::Disk, "noatime", Knowledge::Known),
            (Family::Disk, "nosiud", Knowledge::Unknown),
            (Family::Disk, "size=1m", Knowledge::Unknown),
            (Family::Tmpfs, "size=1m", Knowledge::Known),
            (Family::Tmpfs, "7", Knowledge::Known),
            (Family::Disk, "7", Knowledge::Unknown),
            (Family::Bind, "size=1m", Knowledge::Unknown),
            (Family::Disk, "x-gvfs-show", Knowledge::Known),
            (Family::Disk, "x-systemd.verity", Knowledge::Unknown),
            (Family::Disk, "x-systemd.growfs", Knowledge::Known),
            (Family::Disk, "x-systemd.graceful-option=a", Knowledge::NotJudged),
            (Family::Disk, "context=a", Knowledge::NotJudged),
            (Family::Overlay, "metacopy=off", Knowledge::Known),
            (Family::Overlay, "metacopy=on", Knowledge::NotJudged),
            (Family::Smb, "Password=a", Knowledge::Known),
            (Family::Sshfs, "StrictHostKeyChecking=no", Knowledge::Known),
            (Family::Sshfs, "ProxyCommand=a", Knowledge::Unknown),
        ] {
            let option = Options::new(option.as_bytes());
            let known = option.iter().next().map(|option| knowledge(family, &option));
            assert_eq!(known, Some(expected));
        }
    }
}
