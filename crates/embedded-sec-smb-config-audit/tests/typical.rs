//! Whole configurations.

mod common;

use common::{ksmbd, list, run, samba};

#[test]
fn example_with_faults() {
    let text = include_str!("../examples/smb.conf");
    assert_eq!(
        list(text, &samba(4, 18, 8)),
        [
            "high SMB-NOT-SEEN 11",
            "medium SMB-NAME-UNKNOWN 23",
            "medium SMB-COMMAND-ROOT 24",
            "high SMB-COMMAND-INPUT 24",
            "high SMB-SMB1 7",
            "low SMB-SIGNING -",
            "info SMB-ANONYMOUS -",
            "medium SMB-NTLMV1 8",
            "low SMB-BIND-MISSING 5",
            "high SMB-EVERYWHERE -",
            "info SMB-NETBIOS -",
            "medium SMB-READ-WRITE-CONFLICT 17",
            "high SMB-GUEST-WRITE 15",
            "high SMB-LINKS-OUTSIDE 18",
            "medium SMB-USERS-UNLIMITED 28",
            "high SMB-PATH-SYSTEM 27",
            "low SMB-ENCRYPTION 13",
        ]
    );
    let shares = run(text, &samba(4, 18, 8)).iter().last().map(|finding| finding.count);
    assert_eq!(shares, Some(3));
}

/// The setup that the README recommends for Samba.
#[test]
fn samba_for_the_inner_network() {
    let text = "\
[global]
server role = standalone server
interfaces = lo br-lan
bind interfaces only = yes
server min protocol = SMB3
server signing = mandatory
restrict anonymous = 2
disable netbios = yes

[usb]
path = /mnt/usb
valid users = alice
read only = no
";
    assert_eq!(list(text, &samba(4, 20, 0)), ["low SMB-ENCRYPTION 10"]);
}

/// The setup that the README recommends for ksmbd.
#[test]
fn ksmbd_for_the_inner_network() {
    let text = "\
[global]
interfaces = br-lan
bind interfaces only = yes
server min protocol = SMB3_11
server signing = mandatory
smb3 encryption = mandatory
restrict anonymous = 1

[usb]
path = /mnt/usb
valid users = alice
read only = no
";
    assert_eq!(list(text, &ksmbd(3, 5, 7)), [""; 0]);
}
