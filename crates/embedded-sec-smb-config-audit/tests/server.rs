//! Protocols, logins, passwords and roles.

mod common;

use common::{check, check_global, list, policy, samba, POLICY, QUIET, SHARE};
use embedded_sec_smb_config_audit::Program;

#[test]
fn protocols() {
    check_global(
        &POLICY,
        &[
            ("", &[]),
            ("server min protocol = NT1", &["high SMB-SMB1 7"]),
            ("min protocol = LANMAN1", &["high SMB-SMB1 7"]),
            ("SERVER MINPROTOCOL = core", &["high SMB-SMB1 7"]),
            ("server min protocol = default", &["high SMB-SMB1 7"]),
            ("server min protocol = SMB2_10", &[]),
            ("server min protocol = SMB3", &[]),
            ("max protocol = NT1", &["high SMB-SMB1-ONLY 7"]),
            ("server max protocol = SMB2", &["medium SMB-NO-SMB3 7"]),
            (
                "server min protocol = SMB3\nserver max protocol = SMB2",
                &["medium SMB-NO-SMB3 8", "medium SMB-PROTOCOL-RANGE 7"],
            ),
            ("server min protocol = new", &["medium SMB-VALUE-UNCLEAR 7"]),
            ("client min protocol = CORE", &["low SMB-CLIENT-SMB1 7"]),
        ],
    );
}

#[test]
fn defaults_depend_on_the_version() {
    let text = format!("[global]\n{QUIET}{SHARE}");
    let since_4_5 = ["high SMB-SMB1-DEFAULT -", "info SMB-CLIENT-SMB1 -"];
    let before = [
        "high SMB-SMB1-DEFAULT -",
        "info SMB-CLIENT-SMB1 -",
        "medium SMB-NTLMV1-DEFAULT -",
    ];
    assert_eq!(list(&text, &samba(4, 25, 0)), [""; 0]);
    assert_eq!(list(&text, &samba(4, 11, 0)), [""; 0]);
    assert_eq!(list(&text, &samba(4, 10, 18)), since_4_5);
    assert_eq!(list(&text, &samba(4, 5, 0)), since_4_5);
    assert_eq!(list(&text, &samba(4, 4, 16)), before);
    // Without a version, everything that some version does.
    assert_eq!(list(&text, &policy(Program::Samba(None))), before);
    let with_3_6 = list(&text, &samba(3, 6, 25));
    assert_eq!(with_3_6[0], "high SMB-SMB1-ONLY -");
    assert_eq!(with_3_6[1..], before);
}

#[test]
fn explicit_values_do_not_need_a_version() {
    check_global(
        &policy(Program::Samba(None)),
        &[(
            "server min protocol = SMB2\nclient min protocol = SMB2\nntlm auth = no",
            &["info SMB-NAME-NOT-EVERYWHERE 7"],
        )],
    );
    // The name is newer than 3.6, so the default counts.
    let found = list(
        &format!("[global]\n{QUIET}server min protocol = SMB2\n{SHARE}"),
        &samba(3, 6, 25),
    );
    assert_eq!(found[0], "medium SMB-NAME-TOO-NEW 7");
    assert!(found.contains(&String::from("high SMB-SMB1-DEFAULT -")));
}

#[test]
fn logins() {
    check_global(
        &POLICY,
        &[
            ("ntlm auth = yes", &["medium SMB-NTLMV1 7"]),
            ("ntlm auth = ntlmv1-permitted", &["medium SMB-NTLMV1 7"]),
            ("ntlm auth = ntlmv2-only", &[]),
            (
                "ntlm auth = maybe",
                &["medium SMB-VALUE-UNCLEAR 7", "medium SMB-NTLMV1 7"],
            ),
            ("lanman auth = yes", &["medium SMB-LANMAN 7"]),
            ("raw NTLMv2 auth = yes", &["low SMB-RAW-NTLMV2 7"]),
            ("null passwords = 1", &["high SMB-NULL-PASSWORDS 7"]),
            ("encrypt passwords = No", &["high SMB-PLAIN-PASSWORDS 7"]),
            ("client plaintext auth = yes", &["medium SMB-CLIENT-LOGIN 7"]),
            ("client NTLMv2 auth = no", &["medium SMB-CLIENT-LOGIN 7"]),
            ("client NTLMv2 auth = yes", &[]),
            ("passwd chat debug = yes", &["medium SMB-SECRETS-LOGGED 7"]),
            ("debug encryption = yes", &["medium SMB-SECRETS-LOGGED 7"]),
            (
                "restrict anonymous = 0",
                &["low SMB-REPEATED 7", "info SMB-ANONYMOUS 7"],
            ),
        ],
    );
}

#[test]
fn signing_and_encryption() {
    let before = "\
[global]
restrict anonymous = 2
disable netbios = yes
interfaces = lo br-lan
bind interfaces only = yes
";
    check(
        before,
        SHARE,
        &POLICY,
        &[
            ("", &["low SMB-SIGNING -", "low SMB-ENCRYPTION 7"]),
            ("server signing = mandatory", &["low SMB-ENCRYPTION 7"]),
            (
                "server signing = auto",
                &["low SMB-SIGNING 6", "low SMB-ENCRYPTION 7"],
            ),
            (
                "server signing = required",
                &[
                    "medium SMB-VALUE-UNCLEAR 6",
                    "low SMB-SIGNING 6",
                    "low SMB-ENCRYPTION 7",
                ],
            ),
            (
                "smb encrypt = desired",
                &["low SMB-SIGNING -", "low SMB-ENCRYPTION 7"],
            ),
            ("smb encrypt = mandatory", &[]),
            (
                "smb encrypt = off\n[x]\nsmb encrypt = required\npath = /srv/x\nvalid users = bob",
                &[
                    "low SMB-SIGNING -",
                    "medium SMB-ENCRYPTION-CONFLICT 8",
                    "low SMB-ENCRYPTION 11",
                ],
            ),
        ],
    );
}

#[test]
fn roles() {
    check_global(
        &POLICY,
        &[
            ("server role = standalone server", &[]),
            (
                "server role = Active Directory Domain Controller",
                &["medium SMB-DOMAIN-CONTROLLER 7"],
            ),
            (
                "server role = controller",
                &["medium SMB-VALUE-UNCLEAR 7", "medium SMB-DOMAIN-CONTROLLER 7"],
            ),
            (
                "server role = DC",
                &["medium SMB-VALUE-UNCLEAR 7", "medium SMB-DOMAIN-CONTROLLER 7"],
            ),
            ("domain logons = yes", &["medium SMB-DOMAIN-CONTROLLER 7"]),
            ("security = user", &[]),
            ("security = ads", &["info SMB-DOMAIN-MEMBER 7"]),
            ("security = share", &["medium SMB-SECURITY-OLD 7"]),
            ("map to guest = Bad Password", &["medium SMB-GUEST-SILENT 7"]),
            ("guest account = root", &["high SMB-GUEST-ROOT 7"]),
            ("guest account = guest", &[]),
        ],
    );
}

#[test]
fn password_files() {
    check_global(
        &POLICY,
        &[
            ("passdb backend = tdbsam", &[]),
            (
                "passdb backend = smbpasswd:/etc/samba/smbpasswd",
                &["low SMB-PASSWORD-FILE-OLD 7"],
            ),
            (
                "passdb backend = smbpasswd:/tmp/smbpasswd",
                &["low SMB-PASSWORD-FILE-OLD 7", "high SMB-PASSWORD-FILE-PLACE 7"],
            ),
            (
                "passdb backend = tdbsam:/var/tmp/x.tdb",
                &["high SMB-PASSWORD-FILE-PLACE 7"],
            ),
            (
                "smb passwd file = /dev/shm/x",
                &["high SMB-PASSWORD-FILE-PLACE 7"],
            ),
            ("passdb backend = ldapsam:ldap://192.0.2.1", &[]),
            (
                "passdb backend = ldapsam:ldap://192.0.2.1\nldap ssl = off",
                &["medium SMB-LDAP-PLAIN 7"],
            ),
            (
                "passdb backend = ldapsam:\"ldaps://a.example ldap://b.example\"\nldap ssl = off",
                &["medium SMB-LDAP-PLAIN 7"],
            ),
            (
                "passdb backend = ldapsam:ldaps://192.0.2.1\nldap ssl = off",
                &[],
            ),
            (
                "passdb backend = ldapsam:ldap://localhost\nldap ssl = no",
                &["medium SMB-VALUE-UNCLEAR 8", "low SMB-LDAP-PLAIN 7"],
            ),
        ],
    );
}

#[test]
fn shares_of_users() {
    check_global(
        &POLICY,
        &[
            ("usershare max shares = 0", &[]),
            ("usershare allow guests = yes", &[]),
            ("usershare max shares = 100", &["medium SMB-USER-SHARES 7"]),
            (
                "usershare max shares = 100\nusershare allow guests = yes",
                &["high SMB-USER-SHARES 7"],
            ),
            (
                "usershare max shares = 100\nusershare owner only = no",
                &["high SMB-USER-SHARES 7"],
            ),
        ],
    );
}
