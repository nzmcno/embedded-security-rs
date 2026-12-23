//! File systems from other machines, FUSE, and passwords.

mod common;

use common::unknown;

/// Checks `start` followed by each option list. `start` ends with the three
/// protections, so only findings about the type remain.
fn check(start: &str, cases: &[(&str, &str)]) {
    for (options, expected) in cases {
        let line = format!("{start} nosuid,nodev,noexec{options}");
        assert_eq!(unknown(&line), *expected, "{line}");
    }
}

#[test]
fn protection_of_nfs() {
    check(
        "192.0.2.1:/a /media/a nfs",
        &[
            ("", "medium NFS-UNPROTECTED 3, low NFS-VERSION 3"),
            (",vers=4.2", "medium NFS-UNPROTECTED 3"),
            (",vers=4.2,sec=sys", "medium NFS-UNPROTECTED 3"),
            (",vers=4.2,sec=krb5p", ""),
            (",v4.2,sec=krb5p", ""),
            // The weakest of several counts.
            (",vers=4.2,sec=krb5p:sys", "medium NFS-UNPROTECTED 3"),
            (",vers=4.2,sec=krb5i", "low NFS-PARTLY-PROTECTED 3"),
            (",vers=4.2,xprtsec=mtls", "low NFS-PARTLY-PROTECTED 3"),
            (",vers=4.2,sec=krb5,xprtsec=tls", ""),
            (
                ",vers=4.2,sec=example",
                "medium VALUE-UNCLEAR 3, medium NFS-UNPROTECTED 3",
            ),
        ],
    );
    check(
        "192.0.2.1:/a /media/a nfs4",
        &[(",sec=krb5p", ""), ("", "medium NFS-UNPROTECTED 3")],
    );
    // The programs of the device come from the network.
    assert_eq!(
        unknown("192.0.2.1:/a /usr nfs4 ro,nodev"),
        "high NFS-UNPROTECTED 3"
    );
}

#[test]
fn details_of_nfs() {
    check(
        "192.0.2.1:/a /media/a nfs",
        &[
            (",sec=krb5p", "low NFS-VERSION 3"),
            (",sec=krb5p,nfsvers=3", "low NFS-VERSION 3"),
            (",sec=krb5p,v3", "low NFS-VERSION 3"),
            (",sec=krb5p,vers=9", "medium VALUE-UNCLEAR 3"),
            (",sec=krb5p,vers=4,soft", "low NFS-UNRELIABLE 3"),
            (",sec=krb5p,vers=4,soft,hard", ""),
            (",sec=krb5p,vers=4,proto=udp", "low NFS-UNRELIABLE 3"),
            (",sec=krb5p,vers=4,nolock", "low NFS-UNRELIABLE 3"),
            (",sec=krb5p,vers=4,local_lock=all", "low NFS-UNRELIABLE 3"),
            (",sec=krb5p,vers=4,noresvport", "low NFS-UNPRIVILEGED-PORT 3"),
        ],
    );
}

#[test]
fn protection_of_smb() {
    check(
        "//192.0.2.1/a /media/a cifs",
        &[
            (",vers=3.1.1,seal", ""),
            (
                "",
                "low SMB-VERSION-OPEN 3, low SMB-NOT-ENCRYPTED 3, low SMB-NOT-SIGNED 3",
            ),
            (
                ",vers=1.0,seal,sign",
                "medium SMB-VERSION-OLD 3, low SMB-NOT-ENCRYPTED 3",
            ),
            (",vers=2.1,sec=ntlmsspi", "low SMB-NOT-ENCRYPTED 3"),
            (",vers=3,seal,guest", "medium SMB-GUEST 3"),
            (",vers=3,seal,sec=none", "medium SMB-LOGIN-WEAK 3"),
            (",vers=3,seal,sec=example", "medium VALUE-UNCLEAR 3"),
            (",vers=3,seal,noperm", "medium SMB-NO-PERMISSIONS 3"),
            (",vers=3,seal,noperm,multiuser", ""),
            (",vers=3,seal,file_mode=0777", "medium MASK-OPEN 3"),
            (",vers=3,seal,dir_mode=0750", ""),
        ],
    );
    check("//192.0.2.1/a /media/a smb3", &[(",seal", "")]);
}

#[test]
fn passwords() {
    check(
        "//192.0.2.1/a /media/a cifs",
        &[
            (
                ",vers=3,seal,username=a,password=b",
                "high CREDENTIAL-IN-OPTIONS 3",
            ),
            (
                ",vers=3,seal,PASS=b,password2=c",
                "high CREDENTIAL-IN-OPTIONS 3*2",
            ),
            (",vers=3,seal,username=a%b", "high CREDENTIAL-IN-OPTIONS 3"),
            (",vers=3,seal,username=a,password=", "medium PASSWORD-EMPTY 3"),
            (",vers=3,seal,credentials=/etc/a", "info CREDENTIAL-FILE 3"),
        ],
    );
    check(
        "//name:example@192.0.2.1/a /media/a cifs",
        &[(",vers=3,seal", "high CREDENTIAL-IN-SOURCE 3")],
    );
    check("LABEL=a:b@c /data ext4", &[("", "")]);
    check(
        "/data/a /data/a ecryptfs",
        &[
            (
                ",key=passphrase:passphrase_passwd=b",
                "high CREDENTIAL-IN-OPTIONS 3, low OPTION-UNKNOWN 3, medium TYPE-UNKNOWN 3",
            ),
            (
                ",key=passphrase:passphrase_passwd_file=/b",
                "low OPTION-UNKNOWN 3, medium TYPE-UNKNOWN 3",
            ),
        ],
    );
}

#[test]
fn passwords_in_lines_that_are_not_judged() {
    assert_eq!(
        unknown("#//192.0.2.1/a /a cifs username=a,password=b"),
        "medium CREDENTIAL-IN-COMMENT 3"
    );
    assert_eq!(
        unknown("//192.0.2.1/a a cifs password=b"),
        "medium LINE-MALFORMED 3, medium CREDENTIAL-IN-COMMENT 3"
    );
}

#[test]
fn sshfs() {
    check(
        "name@files.example:/a /media/a fuse.sshfs",
        &[
            ("", ""),
            (",IdentityFile=/etc/a,reconnect", ""),
            (",StrictHostKeyChecking=yes", ""),
            (",StrictHostKeyChecking=no", "medium HOST-KEY-NOT-CHECKED 3"),
            (
                ",UserKnownHostsFile=/dev/null",
                "medium HOST-KEY-NOT-CHECKED 3",
            ),
            (
                ",stricthostkeychecking=accept-new",
                "low HOST-KEY-FIRST-USE 3",
            ),
            (",StrictHostKeyChecking=maybe", "medium VALUE-UNCLEAR 3"),
            (",directport=1000", "medium SSH-BYPASSED 3"),
            (",ssh_command=a", "medium OPTION-NOT-JUDGED 3"),
            (",allow_other", "medium ALLOW-OTHER 3"),
            (",allow_other,default_permissions", "low ALLOW-OTHER 3"),
        ],
    );
}

#[test]
fn other_types() {
    check(
        "share /media/a 9p",
        &[
            ("", "medium 9P-UNPROTECTED 3"),
            (",trans=tcp", "medium 9P-UNPROTECTED 3"),
            (",trans=virtio,access=user", ""),
            (",trans=virtio,access=any", "low 9P-SHARED-ACCESS 3"),
            (",trans=example", "medium VALUE-UNCLEAR 3"),
        ],
    );
    check(
        "192.0.2.1:/ /media/a ceph",
        &[
            ("", "medium NETWORK-NOT-JUDGED 3"),
            (
                ",secret=a",
                "high CREDENTIAL-IN-OPTIONS 3, medium NETWORK-NOT-JUDGED 3",
            ),
        ],
    );
    check("share /media/a virtiofs", &[("", "info HOST-SHARE 3")]);
    check(
        "example /media/a fuse.example",
        &[
            ("", "low TYPE-UNKNOWN 3"),
            (
                ",allow_other",
                "low TYPE-UNKNOWN 3, medium ALLOW-OTHER 3",
            ),
        ],
    );
    // The old form, with the program in the first field.
    check(
        "curlftpfs#192.0.2.1 /media/a fuse",
        &[
            ("", "medium NETWORK-NOT-JUDGED 3"),
            (
                ",user=a:b",
                "high CREDENTIAL-IN-OPTIONS 3, medium NETWORK-NOT-JUDGED 3",
            ),
        ],
    );
}
