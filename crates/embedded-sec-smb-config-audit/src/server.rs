//! Protocols, logins and other settings of the whole server.

use crate::commands::is_in_temporary_directory;
use crate::finding::{Finding, FindingKind, Report, Severity};
use crate::policy::Policy;
use crate::reader::Values;
use crate::settings::Key;
use crate::text::Text;
use crate::values::{self, allows_ntlmv1, requires_encryption, NT1, SMB3_00};

pub(crate) fn check(policy: &Policy<'_>, global: &Values<'_>, report: &mut dyn Report) {
    check_protocols(policy, global, report);
    check_signing(policy, global, report);
    check_anonymous(global, report);
    if let Some(guest) = global.filled(Key::GuestAccount) {
        if is_root(guest.value) {
            report.add(guest.finding(Severity::High, FindingKind::GuestRoot));
        }
    }
    if policy.is_samba() {
        check_role(global, report);
        check_logins(policy, global, report);
        check_password_files(global, report);
        check_user_shares(global, report);
    }
}

/// Whether clients with an unknown name can become guests. In both programs, a client
/// without a name gets into shares with `guest ok` anyway. ksmbd has no word in its
/// manual page that would tell the two apart, so it counts as yes there.
pub(crate) fn lets_guests_in(policy: &Policy<'_>, global: &Values<'_>) -> bool {
    !policy.is_samba()
        || has_old_security(global)
        || global
            .get(Key::MapToGuest)
            .is_some_and(|setting| !setting.value.is("never"))
}

/// Whether the text is a name or number of root, perhaps with a domain or with the
/// sign in front of a group.
pub(crate) fn is_root(name: Text<'_>) -> bool {
    let name = name.without_domain();
    let letters = || {
        name.bytes()
            .filter(|byte| *byte != b'+')
            .map(|byte| byte.to_ascii_lowercase())
    };
    letters().eq("root".bytes())
        || (letters().next().is_some() && letters().all(|byte| byte == b'0'))
}

/// `share` and `server` came before Samba 4.
fn has_old_security(global: &Values<'_>) -> bool {
    global
        .get(Key::Security)
        .is_some_and(|setting| setting.value.is("share") || setting.value.is("server"))
}

fn is_domain_controller(global: &Values<'_>) -> bool {
    // Samba also takes a short form, and ignores blanks here.
    let is_controller = |role: Text<'_>| {
        role.words().any(|word| word.is("controller"))
            || ["dc", "domaincontroller", "activedirectorydomaincontroller"]
                .iter()
                .any(|name| role.is_name(name))
    };
    let has_role = global
        .get(Key::ServerRole)
        .is_some_and(|setting| is_controller(setting.value));
    has_role || global.flag(Key::DomainLogons, false, true)
}

fn check_protocols(policy: &Policy<'_>, global: &Values<'_>, report: &mut dyn Report) {
    let lowest = global.get(Key::ServerMinProtocol);
    let highest = global.get(Key::ServerMaxProtocol);
    let low = lowest.and_then(|setting| values::protocol(setting.value));
    let high = highest.and_then(|setting| values::protocol(setting.value));

    if let (Some(setting), Some((_, high))) = (highest, high) {
        // ksmbd has no SMB1, whatever the text says.
        if high <= NT1 && policy.is_samba() {
            report.add(setting.finding(Severity::High, FindingKind::Smb1Only));
        } else if high < SMB3_00 {
            report.add(setting.finding(Severity::Medium, FindingKind::NoSmb3));
        }
    } else if policy.is_samba() && policy.version().is_some() && policy.may_be_before(4, 0, 0) {
        // SMB2 had to be switched on.
        report.add(Finding::new(Severity::High, FindingKind::Smb1Only));
    }

    if policy.is_samba() {
        match (lowest, low) {
            (Some(setting), Some((low, _))) if low <= NT1 => {
                report.add(setting.finding(Severity::High, FindingKind::Smb1));
            }
            (_, Some(_)) => {}
            // Samba 4.11 raised the default.
            (_, None) if policy.may_be_before(4, 11, 0) => {
                report.add(Finding::new(Severity::High, FindingKind::Smb1Default));
            }
            (_, None) => {}
        }
        let client = global.get(Key::ClientMinProtocol);
        match client.and_then(|setting| values::protocol(setting.value).zip(Some(setting))) {
            Some(((low, _), setting)) if low <= NT1 => {
                report.add(setting.finding(Severity::Low, FindingKind::ClientSmb1));
            }
            Some(_) => {}
            None if policy.may_be_before(4, 11, 0) => {
                report.add(Finding::new(Severity::Info, FindingKind::ClientSmb1));
            }
            None => {}
        }
    }

    if let (Some(lowest), Some(highest), Some((low, _)), Some((_, high))) =
        (lowest, highest, low, high)
    {
        if low > high {
            let finding = lowest.finding(Severity::Medium, FindingKind::ProtocolRange);
            report.add(finding.related(Some(highest.line)));
        }
    }
}

fn check_signing(policy: &Policy<'_>, global: &Values<'_>, report: &mut dyn Report) {
    let is_encrypted = global
        .get(Key::Encrypt)
        .is_some_and(|setting| requires_encryption(setting.value, policy.is_samba()));
    if is_encrypted || (policy.is_samba() && is_domain_controller(global)) {
        return;
    }
    match global.get(Key::ServerSigning) {
        Some(setting) if setting.value.is("mandatory") => {}
        Some(setting) => {
            report.add(setting.finding(Severity::Low, FindingKind::SigningOptional));
        }
        None => report.add(Finding::new(Severity::Low, FindingKind::SigningOptional)),
    }
}

fn check_anonymous(global: &Values<'_>, report: &mut dyn Report) {
    match global.get(Key::RestrictAnonymous) {
        Some(setting) if matches!(setting.value.number(), Some(1 | 2)) => {}
        Some(setting) => report.add(setting.finding(Severity::Info, FindingKind::Anonymous)),
        None => report.add(Finding::new(Severity::Info, FindingKind::Anonymous)),
    }
}

fn check_role(global: &Values<'_>, report: &mut dyn Report) {
    if is_domain_controller(global) {
        let place = global
            .get(Key::ServerRole)
            .or_else(|| global.get(Key::DomainLogons));
        let finding = Finding::new(Severity::Medium, FindingKind::DomainController);
        report.add(finding.at(place.map(|setting| setting.line)));
    }
    if let Some(security) = global.get(Key::Security) {
        if security.value.is("domain") || security.value.is("ads") {
            report.add(security.finding(Severity::Info, FindingKind::DomainMember));
        }
        if has_old_security(global) {
            report.add(security.finding(Severity::Medium, FindingKind::SecurityOld));
        }
    }
    if let Some(guests) = global.get(Key::MapToGuest) {
        if guests.value.is_name("badpassword") {
            report.add(guests.finding(Severity::Medium, FindingKind::GuestSilent));
        }
    }
}

fn check_logins(policy: &Policy<'_>, global: &Values<'_>, report: &mut dyn Report) {
    match global.get(Key::NtlmAuth) {
        Some(setting) => {
            // A value that is not documented is treated like the weakest one.
            if allows_ntlmv1(setting.value) != Some(false) {
                report.add(setting.finding(Severity::Medium, FindingKind::Ntlmv1));
            }
        }
        None if policy.may_be_before(4, 5, 0) => {
            report.add(Finding::new(Severity::Medium, FindingKind::Ntlmv1Default));
        }
        None => {}
    }
    // The value that is weak, for settings with yes and no.
    for (key, weak, severity, kind) in [
        (Key::LanmanAuth, true, Severity::Medium, FindingKind::Lanman),
        (Key::RawNtlmv2Auth, true, Severity::Low, FindingKind::RawNtlmv2),
        (Key::NullPasswords, true, Severity::High, FindingKind::NullPasswords),
        (Key::EncryptPasswords, false, Severity::High, FindingKind::PlainPasswords),
        (Key::ClientLanmanAuth, true, Severity::Medium, FindingKind::ClientLogin),
        (Key::ClientPlaintextAuth, true, Severity::Medium, FindingKind::ClientLogin),
        (Key::ClientNtlmv2Auth, false, Severity::Medium, FindingKind::ClientLogin),
        (Key::PasswdChatDebug, true, Severity::Medium, FindingKind::SecretsLogged),
        (Key::DebugEncryption, true, Severity::Medium, FindingKind::SecretsLogged),
        (Key::AllowInsecureWideLinks, true, Severity::Low, FindingKind::LinksAllowed),
    ] {
        if let Some(setting) = global.get(key) {
            if setting.flag().unwrap_or(weak) == weak {
                report.add(setting.finding(severity, kind));
            }
        }
    }
}

fn check_password_files(global: &Values<'_>, report: &mut dyn Report) {
    if let Some(backend) = global.filled(Key::PassdbBackend) {
        let (_, location) = backend.value.cut(b':');
        if backend.value.starts_with("smbpasswd") {
            report.add(backend.finding(Severity::Low, FindingKind::PasswordFileOld));
        }
        if backend.value.starts_with("ldapsam") {
            let has_tls = global
                .get(Key::LdapSsl)
                .map_or(true, |setting| setting.value.is("start tls"));
            if let Some(severity) = location.filter(|_| !has_tls).and_then(plain_ldap) {
                report.add(backend.finding(severity, FindingKind::LdapPlain));
            }
        } else if location.is_some_and(is_in_temporary_directory) {
            report.add(backend.finding(Severity::High, FindingKind::PasswordFilePlace));
        }
    }
    if let Some(file) = global.filled(Key::SmbPasswdFile) {
        if is_in_temporary_directory(file.value) {
            report.add(file.finding(Severity::High, FindingKind::PasswordFilePlace));
        }
    }
}

/// How serious it is that a list of LDAP servers is used without TLS. `None` if it
/// has no address without protection.
fn plain_ldap(servers: Text<'_>) -> Option<Severity> {
    // The host stands between the slashes, perhaps with a port.
    let is_local = |url: Text<'_>| {
        url.components().nth(1).is_some_and(|host| {
            let (name, _) = host.cut(b':');
            name.is("localhost")
                || host.starts_with("[::1]")
                || name
                    .network()
                    .is_some_and(|(address, _)| address.is_loopback())
        })
    };
    servers
        .command_parts()
        .filter(|url| url.starts_with("ldap:"))
        .map(|url| {
            if is_local(url) {
                Severity::Low
            } else {
                Severity::Medium
            }
        })
        .max()
}

fn check_user_shares(global: &Values<'_>, report: &mut dyn Report) {
    let Some(limit) = global.get(Key::UsershareMaxShares) else {
        return;
    };
    if limit.value.number() == Some(0) {
        return;
    }
    // Weaker rules for them count only if there can be some.
    let allows_guests = global.flag(Key::UsershareAllowGuests, false, true);
    let allows_all_paths = !global.flag(Key::UsershareOwnerOnly, true, false);
    let severity = if allows_guests || allows_all_paths {
        Severity::High
    } else {
        Severity::Medium
    };
    report.add(limit.finding(severity, FindingKind::UserShares));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ldap_servers() {
        for (servers, expected) in [
            ("ldap://localhost", Some(Severity::Low)),
            ("ldap://127.0.0.1:389/", Some(Severity::Low)),
            ("ldap://[::1]:389", Some(Severity::Low)),
            ("ldap://localhost.example", Some(Severity::Medium)),
            ("ldap://127.example", Some(Severity::Medium)),
            ("ldap://localhost ldap://192.0.2.1", Some(Severity::Medium)),
            ("ldap:", Some(Severity::Medium)),
            ("ldaps://192.0.2.1", None),
        ] {
            assert_eq!(plain_ldap(Text::new(servers.as_bytes())), expected, "{servers}");
        }
    }

    #[test]
    fn names_of_root() {
        for name in ["root", "Root", "0", "00", "+root", "\"+root\"", "EXAMPLE\\root"] {
            assert!(is_root(Text::new(name.as_bytes())), "{name}");
        }
        for name in ["", "nobody", "rooty", "1000", "@staff"] {
            assert!(!is_root(Text::new(name.as_bytes())), "{name}");
        }
    }
}
