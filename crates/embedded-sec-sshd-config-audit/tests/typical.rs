//! The typical configurations of the README.

mod common;

use common::{audit_file, found, version};
use embedded_sec_sshd_config_audit::{audit, Findings, Input};

const KEYS_ONLY: &str = "\
# Only keys, only the maintainers.
Port 22
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM yes
AllowGroups maintainers
AllowTcpForwarding no
AllowStreamLocalForwarding no
AllowAgentForwarding no
Subsystem sftp internal-sftp
";

#[test]
fn keys_only() {
    assert_eq!(
        found(&audit_file(KEYS_ONLY, version(9, 9))),
        "info LISTENS-EVERYWHERE 0, info DEFAULTS-ASSUMED 0"
    );
    assert_eq!(
        found(&audit_file(KEYS_ONLY, None)),
        "low KBDINT-OLD-NAME 5, info LISTENS-EVERYWHERE 0, info DEFAULTS-ASSUMED 0, \
         low ALGORITHM-DEFAULTS 0"
    );
}

/// In the style of a file that a distribution installs.
#[test]
fn distribution() {
    let text = "\
Include /etc/ssh/sshd_config.d/*.conf
KbdInteractiveAuthentication no
UsePAM yes
X11Forwarding yes
PrintMotd no
AcceptEnv LANG LC_*
Subsystem sftp /usr/lib/openssh/sftp-server
";
    assert_eq!(
        found(&audit_file(text, version(9, 2))),
        "medium INCLUDE 1, low X11 4, medium PASSWORD 0, info FORWARDING 0, \
         info NO-LOGIN-LIST 0, info LISTENS-EVERYWHERE 0, info DEFAULTS-ASSUMED 0"
    );
}

/// Passwords seem to be off.
#[test]
fn passwords_through_pam() {
    let text = "PasswordAuthentication no\nUsePAM yes\nPermitRootLogin yes\n";
    assert_eq!(
        found(&audit_file(text, version(9, 9))),
        "medium KBDINT-PASSWORD 0, high ROOT-PASSWORD 3, info FORWARDING 0, \
         info NO-LOGIN-LIST 0, info LISTENS-EVERYWHERE 0, info DEFAULTS-ASSUMED 0"
    );
}

/// A block that takes back what the global part says.
#[test]
fn exception_for_a_network() {
    let text = format!(
        "{KEYS_ONLY}Match Address 192.0.2.0/24\nPasswordAuthentication yes\nPermitRootLogin yes\n"
    );
    assert_eq!(
        found(&audit_file(&text, version(9, 9))),
        "medium PASSWORD 13*, high ROOT-PASSWORD 14*, info LISTENS-EVERYWHERE 0, \
         info DEFAULTS-ASSUMED 0"
    );
}

/// The judged part of the output of `sshd -T`, with some other lines.
#[test]
fn output_of_sshd() {
    let text = "\
port 22
addressfamily any
listenaddress [::]:22
listenaddress 0.0.0.0:22
usepam yes
logingracetime 120
x11displayoffset 10
maxauthtries 6
permitrootlogin without-password
ignorerhosts yes
hostbasedauthentication no
pubkeyauthentication yes
gssapiauthentication no
passwordauthentication no
kbdinteractiveauthentication no
x11forwarding no
strictmodes yes
permitemptypasswords no
gatewayports no
allowtcpforwarding no
allowagentforwarding no
disableforwarding no
allowstreamlocalforwarding no
loglevel INFO
authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2
authorizedkeyscommand none
trustedusercakeys none
versionaddendum none
ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
macs hmac-sha2-256-etm@openssh.com
kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
hostkeyalgorithms ssh-ed25519,rsa-sha2-512
pubkeyacceptedalgorithms ssh-ed25519,sk-ssh-ed25519@openssh.com
allowgroups maintainers
authenticationmethods any
subsystem sftp internal-sftp
permittunnel no
permituserenvironment no
";
    let findings: Findings<16> = audit(text.as_bytes(), Input::Effective, None);
    assert_eq!(found(&findings), "info LISTENS-EVERYWHERE 3, info ONE-CONNECTION 0");
}
