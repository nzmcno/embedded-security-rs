//! Names of options and settings that a finding can be about.

macro_rules! items {
    ($($variant:ident $name:literal,)*) => {
        /// An option of `exports` or a setting of `nfs.conf`.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum Item {
            $(
                #[doc = concat!("`", $name, "`")]
                $variant,
            )*
        }

        impl Item {
            /// The name as it is written in the file.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)*
                }
            }
        }
    };
}

items! {
    Ro "ro",
    Rw "rw",
    Sync "sync",
    Async "async",
    RootSquash "root_squash",
    NoRootSquash "no_root_squash",
    AllSquash "all_squash",
    NoAllSquash "no_all_squash",
    Secure "secure",
    Insecure "insecure",
    SubtreeCheck "subtree_check",
    NoSubtreeCheck "no_subtree_check",
    Wdelay "wdelay",
    NoWdelay "no_wdelay",
    Hide "hide",
    Nohide "nohide",
    Crossmnt "crossmnt",
    Nocrossmnt "nocrossmnt",
    SecureLocks "secure_locks",
    InsecureLocks "insecure_locks",
    AuthNlm "auth_nlm",
    NoAuthNlm "no_auth_nlm",
    Acl "acl",
    NoAcl "no_acl",
    Nordirplus "nordirplus",
    Pnfs "pnfs",
    NoPnfs "no_pnfs",
    SecurityLabel "security_label",
    SignFh "sign_fh",
    NoSignFh "no_sign_fh",
    Mountpoint "mountpoint",
    Mp "mp",
    Fsid "fsid",
    Anonuid "anonuid",
    Anongid "anongid",
    Sec "sec",
    Xprtsec "xprtsec",
    Refer "refer",
    Replicas "replicas",
    Reexport "reexport",
    ReadIo "read_io",
    WriteIo "write_io",
    Vers2 "vers2",
    Vers3 "vers3",
    Vers4 "vers4",
    Vers41 "vers4.1",
    Vers42 "vers4.2",
    Udp "udp",
    Rdma "rdma",
    Host "host",
    Rootdir "rootdir",
    FhKeyFile "fh-key-file",
    AvoidDns "avoid-dns",
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(Item::NoRootSquash.name(), "no_root_squash");
        assert_eq!(Item::Vers41.name(), "vers4.1");
        assert_eq!(Item::FhKeyFile.name(), "fh-key-file");
    }
}
