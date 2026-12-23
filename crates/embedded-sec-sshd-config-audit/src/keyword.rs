//! Keywords of `sshd_config`.

use core::fmt;

use crate::OpenSshVersion;

/// A keyword that this crate judges. `Display` gives its usual spelling.
///
/// Old names count as their current one, except
/// [`ChallengeResponseAuthentication`](Self::ChallengeResponseAuthentication).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)] // The names are those of sshd_config(5).
#[non_exhaustive]
pub enum Keyword {
    PermitRootLogin,
    PasswordAuthentication,
    KbdInteractiveAuthentication,
    /// Also `SKeyAuthentication`. A keyword of its own up to OpenSSH 8.6, then
    /// another name for `KbdInteractiveAuthentication`.
    ChallengeResponseAuthentication,
    UsePam,
    PermitEmptyPasswords,
    PubkeyAuthentication,
    AuthenticationMethods,
    HostbasedAuthentication,
    IgnoreRhosts,
    GssapiAuthentication,
    StrictModes,
    PermitUserEnvironment,
    AuthorizedKeysFile,
    AuthorizedKeysCommand,
    AuthorizedPrincipalsCommand,
    TrustedUserCaKeys,
    AllowUsers,
    DenyUsers,
    AllowGroups,
    DenyGroups,
    X11Forwarding,
    AllowTcpForwarding,
    AllowStreamLocalForwarding,
    AllowAgentForwarding,
    GatewayPorts,
    PermitTunnel,
    DisableForwarding,
    Port,
    ListenAddress,
    MaxAuthTries,
    LoginGraceTime,
    LogLevel,
    Protocol,
    Ciphers,
    Macs,
    KexAlgorithms,
    HostKeyAlgorithms,
    PubkeyAcceptedAlgorithms,
    HostbasedAcceptedAlgorithms,
    CaSignatureAlgorithms,
}

/// Number of keywords in [`Keyword`].
pub(crate) const COUNT: usize = Keyword::CaSignatureAlgorithms as usize + 1;

/// All of them, in the order of their numbers.
pub(crate) const ALL: [Keyword; COUNT] = [
    Keyword::PermitRootLogin,
    Keyword::PasswordAuthentication,
    Keyword::KbdInteractiveAuthentication,
    Keyword::ChallengeResponseAuthentication,
    Keyword::UsePam,
    Keyword::PermitEmptyPasswords,
    Keyword::PubkeyAuthentication,
    Keyword::AuthenticationMethods,
    Keyword::HostbasedAuthentication,
    Keyword::IgnoreRhosts,
    Keyword::GssapiAuthentication,
    Keyword::StrictModes,
    Keyword::PermitUserEnvironment,
    Keyword::AuthorizedKeysFile,
    Keyword::AuthorizedKeysCommand,
    Keyword::AuthorizedPrincipalsCommand,
    Keyword::TrustedUserCaKeys,
    Keyword::AllowUsers,
    Keyword::DenyUsers,
    Keyword::AllowGroups,
    Keyword::DenyGroups,
    Keyword::X11Forwarding,
    Keyword::AllowTcpForwarding,
    Keyword::AllowStreamLocalForwarding,
    Keyword::AllowAgentForwarding,
    Keyword::GatewayPorts,
    Keyword::PermitTunnel,
    Keyword::DisableForwarding,
    Keyword::Port,
    Keyword::ListenAddress,
    Keyword::MaxAuthTries,
    Keyword::LoginGraceTime,
    Keyword::LogLevel,
    Keyword::Protocol,
    Keyword::Ciphers,
    Keyword::Macs,
    Keyword::KexAlgorithms,
    Keyword::HostKeyAlgorithms,
    Keyword::PubkeyAcceptedAlgorithms,
    Keyword::HostbasedAcceptedAlgorithms,
    Keyword::CaSignatureAlgorithms,
];

impl Keyword {
    /// All sources of the setting add up, instead of the first one counting.
    pub(crate) const fn accumulates(self) -> bool {
        matches!(
            self,
            Self::Port
                | Self::ListenAddress
                | Self::AllowUsers
                | Self::DenyUsers
                | Self::AllowGroups
                | Self::DenyGroups
        )
    }
}

impl fmt::Display for Keyword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PermitRootLogin => "PermitRootLogin",
            Self::PasswordAuthentication => "PasswordAuthentication",
            Self::KbdInteractiveAuthentication => "KbdInteractiveAuthentication",
            Self::ChallengeResponseAuthentication => "ChallengeResponseAuthentication",
            Self::UsePam => "UsePAM",
            Self::PermitEmptyPasswords => "PermitEmptyPasswords",
            Self::PubkeyAuthentication => "PubkeyAuthentication",
            Self::AuthenticationMethods => "AuthenticationMethods",
            Self::HostbasedAuthentication => "HostbasedAuthentication",
            Self::IgnoreRhosts => "IgnoreRhosts",
            Self::GssapiAuthentication => "GSSAPIAuthentication",
            Self::StrictModes => "StrictModes",
            Self::PermitUserEnvironment => "PermitUserEnvironment",
            Self::AuthorizedKeysFile => "AuthorizedKeysFile",
            Self::AuthorizedKeysCommand => "AuthorizedKeysCommand",
            Self::AuthorizedPrincipalsCommand => "AuthorizedPrincipalsCommand",
            Self::TrustedUserCaKeys => "TrustedUserCAKeys",
            Self::AllowUsers => "AllowUsers",
            Self::DenyUsers => "DenyUsers",
            Self::AllowGroups => "AllowGroups",
            Self::DenyGroups => "DenyGroups",
            Self::X11Forwarding => "X11Forwarding",
            Self::AllowTcpForwarding => "AllowTcpForwarding",
            Self::AllowStreamLocalForwarding => "AllowStreamLocalForwarding",
            Self::AllowAgentForwarding => "AllowAgentForwarding",
            Self::GatewayPorts => "GatewayPorts",
            Self::PermitTunnel => "PermitTunnel",
            Self::DisableForwarding => "DisableForwarding",
            Self::Port => "Port",
            Self::ListenAddress => "ListenAddress",
            Self::MaxAuthTries => "MaxAuthTries",
            Self::LoginGraceTime => "LoginGraceTime",
            Self::LogLevel => "LogLevel",
            Self::Protocol => "Protocol",
            Self::Ciphers => "Ciphers",
            Self::Macs => "MACs",
            Self::KexAlgorithms => "KexAlgorithms",
            Self::HostKeyAlgorithms => "HostKeyAlgorithms",
            Self::PubkeyAcceptedAlgorithms => "PubkeyAcceptedAlgorithms",
            Self::HostbasedAcceptedAlgorithms => "HostbasedAcceptedAlgorithms",
            Self::CaSignatureAlgorithms => "CASignatureAlgorithms",
        })
    }
}

/// What a keyword is for this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Judged(Keyword),
    /// Known to OpenSSH, not judged.
    Other,
    /// The same, but the rest of the line is taken as it stands.
    OtherRaw,
    /// OpenSSH accepts and ignores it.
    Obsolete,
    Match,
    Include,
}

/// Where a keyword may stand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place {
    /// Not in a `Match` block that applies to some connections only.
    Global,
    Anywhere,
}

/// One name that OpenSSH knows.
pub(crate) struct Entry {
    /// In lower case.
    pub name: &'static str,
    pub place: Place,
    pub role: Role,
}

const fn global(name: &'static str, role: Role) -> Entry {
    Entry {
        name,
        place: Place::Global,
        role,
    }
}

const fn anywhere(name: &'static str, role: Role) -> Entry {
    Entry {
        name,
        place: Place::Anywhere,
        role,
    }
}

/// The keywords of OpenSSH portable 10.6p2, with old names.
static ENTRIES: &[Entry] = &[
    anywhere("match", Role::Match),
    anywhere("include", Role::Include),
    anywhere("permitrootlogin", Role::Judged(Keyword::PermitRootLogin)),
    anywhere("passwordauthentication", Role::Judged(Keyword::PasswordAuthentication)),
    anywhere("kbdinteractiveauthentication", Role::Judged(Keyword::KbdInteractiveAuthentication)),
    anywhere(
        "challengeresponseauthentication",
        Role::Judged(Keyword::ChallengeResponseAuthentication),
    ),
    anywhere("skeyauthentication", Role::Judged(Keyword::ChallengeResponseAuthentication)),
    global("usepam", Role::Judged(Keyword::UsePam)),
    anywhere("permitemptypasswords", Role::Judged(Keyword::PermitEmptyPasswords)),
    anywhere("pubkeyauthentication", Role::Judged(Keyword::PubkeyAuthentication)),
    global("dsaauthentication", Role::Judged(Keyword::PubkeyAuthentication)),
    anywhere("authenticationmethods", Role::Judged(Keyword::AuthenticationMethods)),
    anywhere("hostbasedauthentication", Role::Judged(Keyword::HostbasedAuthentication)),
    anywhere("ignorerhosts", Role::Judged(Keyword::IgnoreRhosts)),
    anywhere("gssapiauthentication", Role::Judged(Keyword::GssapiAuthentication)),
    global("strictmodes", Role::Judged(Keyword::StrictModes)),
    global("permituserenvironment", Role::Judged(Keyword::PermitUserEnvironment)),
    anywhere("authorizedkeysfile", Role::Judged(Keyword::AuthorizedKeysFile)),
    anywhere("authorizedkeyscommand", Role::Judged(Keyword::AuthorizedKeysCommand)),
    anywhere("authorizedprincipalscommand", Role::Judged(Keyword::AuthorizedPrincipalsCommand)),
    anywhere("trustedusercakeys", Role::Judged(Keyword::TrustedUserCaKeys)),
    anywhere("allowusers", Role::Judged(Keyword::AllowUsers)),
    anywhere("denyusers", Role::Judged(Keyword::DenyUsers)),
    anywhere("allowgroups", Role::Judged(Keyword::AllowGroups)),
    anywhere("denygroups", Role::Judged(Keyword::DenyGroups)),
    anywhere("x11forwarding", Role::Judged(Keyword::X11Forwarding)),
    anywhere("allowtcpforwarding", Role::Judged(Keyword::AllowTcpForwarding)),
    anywhere("allowstreamlocalforwarding", Role::Judged(Keyword::AllowStreamLocalForwarding)),
    anywhere("allowagentforwarding", Role::Judged(Keyword::AllowAgentForwarding)),
    anywhere("gatewayports", Role::Judged(Keyword::GatewayPorts)),
    anywhere("permittunnel", Role::Judged(Keyword::PermitTunnel)),
    anywhere("disableforwarding", Role::Judged(Keyword::DisableForwarding)),
    global("port", Role::Judged(Keyword::Port)),
    global("listenaddress", Role::Judged(Keyword::ListenAddress)),
    anywhere("maxauthtries", Role::Judged(Keyword::MaxAuthTries)),
    global("logingracetime", Role::Judged(Keyword::LoginGraceTime)),
    anywhere("loglevel", Role::Judged(Keyword::LogLevel)),
    global("protocol", Role::Judged(Keyword::Protocol)),
    global("ciphers", Role::Judged(Keyword::Ciphers)),
    global("macs", Role::Judged(Keyword::Macs)),
    global("kexalgorithms", Role::Judged(Keyword::KexAlgorithms)),
    global("hostkeyalgorithms", Role::Judged(Keyword::HostKeyAlgorithms)),
    anywhere("pubkeyacceptedalgorithms", Role::Judged(Keyword::PubkeyAcceptedAlgorithms)),
    anywhere("pubkeyacceptedkeytypes", Role::Judged(Keyword::PubkeyAcceptedAlgorithms)),
    anywhere("hostbasedacceptedalgorithms", Role::Judged(Keyword::HostbasedAcceptedAlgorithms)),
    anywhere("hostbasedacceptedkeytypes", Role::Judged(Keyword::HostbasedAcceptedAlgorithms)),
    anywhere("casignaturealgorithms", Role::Judged(Keyword::CaSignatureAlgorithms)),
    // Not judged.
    anywhere("acceptenv", Role::Other),
    anywhere("agentsocketpath", Role::Other),
    anywhere("authorizedkeyscommanduser", Role::Other),
    anywhere("authorizedprincipalscommanduser", Role::Other),
    anywhere("authorizedprincipalsfile", Role::Other),
    anywhere("banner", Role::Other),
    anywhere("channeltimeout", Role::Other),
    anywhere("chrootdirectory", Role::Other),
    anywhere("clientalivecountmax", Role::Other),
    anywhere("clientaliveinterval", Role::Other),
    anywhere("exposeauthinfo", Role::Other),
    anywhere("forcecommand", Role::OtherRaw),
    anywhere("hostbasedusesnamefrompacketonly", Role::Other),
    anywhere("ipqos", Role::Other),
    anywhere("kerberosauthentication", Role::Other),
    anywhere("logverbose", Role::Other),
    anywhere("maxsessions", Role::Other),
    anywhere("pamservicename", Role::Other),
    anywhere("permitlisten", Role::Other),
    anywhere("permitopen", Role::Other),
    anywhere("permittty", Role::Other),
    anywhere("permituserrc", Role::Other),
    anywhere("pubkeyauthoptions", Role::Other),
    anywhere("rdomain", Role::Other),
    anywhere("refuseconnection", Role::Other),
    anywhere("rekeylimit", Role::Other),
    anywhere("requiredrsasize", Role::Other),
    anywhere("revokedkeys", Role::Other),
    anywhere("setenv", Role::Other),
    anywhere("streamlocalbindmask", Role::Other),
    anywhere("streamlocalbindunlink", Role::Other),
    anywhere("subsystem", Role::Other),
    anywhere("unusedconnectiontimeout", Role::Other),
    anywhere("x11displayoffset", Role::Other),
    anywhere("x11uselocalhost", Role::Other),
    global("addressfamily", Role::Other),
    global("compression", Role::Other),
    global("fingerprinthash", Role::Other),
    global("gssapicleanupcredentials", Role::Other),
    global("gssapidelegatecredentials", Role::Other),
    global("gssapistrictacceptorcheck", Role::Other),
    global("hostcertificate", Role::Other),
    global("hostdsakey", Role::Other),
    global("hostkey", Role::Other),
    global("hostkeyagent", Role::Other),
    global("ignoreuserknownhosts", Role::Other),
    global("keepalive", Role::Other),
    global("kerberosgetafstoken", Role::Other),
    global("kerberosorlocalpasswd", Role::Other),
    global("kerberosticketcleanup", Role::Other),
    global("maxstartups", Role::Other),
    global("modulifile", Role::Other),
    global("persourcemaxstartups", Role::Other),
    global("persourcenetblocksize", Role::Other),
    global("persourcepenalties", Role::Other),
    global("persourcepenaltyexemptlist", Role::Other),
    global("pidfile", Role::Other),
    global("printlastlog", Role::Other),
    global("printmotd", Role::Other),
    global("securitykeyprovider", Role::Other),
    global("sshdauthpath", Role::Other),
    global("sshdsessionpath", Role::Other),
    global("syslogfacility", Role::Other),
    global("tcpkeepalive", Role::Other),
    global("usedns", Role::Other),
    global("versionaddendum", Role::OtherRaw),
    global("warnweakcrypto", Role::Other),
    global("xauthlocation", Role::Other),
    // Accepted and ignored.
    anywhere("authorizedkeysfile2", Role::Obsolete),
    anywhere("rhostsrsaauthentication", Role::Obsolete),
    anywhere("rsaauthentication", Role::Obsolete),
    global("afstokenpassing", Role::Obsolete),
    global("checkmail", Role::Obsolete),
    global("kerberostgtpassing", Role::Obsolete),
    global("keyregenerationinterval", Role::Obsolete),
    global("reversemappingcheck", Role::Obsolete),
    global("rhostsauthentication", Role::Obsolete),
    global("serverkeybits", Role::Obsolete),
    global("uselogin", Role::Obsolete),
    global("useprivilegeseparation", Role::Obsolete),
    global("verifyreversemapping", Role::Obsolete),
];

/// Finds the entry whose name fits.
pub(crate) fn lookup(is_name: impl Fn(&str) -> bool) -> Option<&'static Entry> {
    ENTRIES.iter().find(|entry| is_name(entry.name))
}

impl Entry {
    /// `true` if the version is known not to have this name yet.
    ///
    /// The numbers are the newest releases that were seen without the name.
    pub(crate) fn is_newer_than(&self, version: OpenSshVersion) -> bool {
        let newest_without = match self.name {
            "authenticationmethods" | "authorizedkeyscommand" => (6, 1),
            "allowstreamlocalforwarding" => (6, 6),
            "pubkeyacceptedkeytypes" | "hostbasedacceptedkeytypes" => (6, 7),
            "authorizedprincipalscommand" => (6, 8),
            "hostkeyalgorithms" => (6, 9),
            "disableforwarding" => (7, 3),
            "casignaturealgorithms" => (7, 8),
            "include" => (8, 1),
            "pubkeyacceptedalgorithms" | "hostbasedacceptedalgorithms" => (8, 4),
            _ => return false,
        };
        version <= OpenSshVersion::new(newest_without.0, newest_without.1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn names_are_lower_case_and_unique() {
        for (index, entry) in ENTRIES.iter().enumerate() {
            assert_eq!(entry.name, entry.name.to_ascii_lowercase());
            let same = ENTRIES.iter().filter(|other| other.name == entry.name);
            assert_eq!(same.count(), 1, "{index}: {}", entry.name);
        }
    }

    #[test]
    fn numbers_fit_the_order() {
        for (index, keyword) in ALL.into_iter().enumerate() {
            assert_eq!(keyword as usize, index);
        }
    }

    #[test]
    fn every_judged_keyword_has_an_entry_with_its_own_name() {
        let mut seen = [false; COUNT];
        for entry in ENTRIES {
            if let Role::Judged(keyword) = entry.role {
                if keyword.to_string().to_ascii_lowercase() == entry.name {
                    seen[keyword as usize] = true;
                }
            }
        }
        assert_eq!(seen, [true; COUNT]);
    }

    #[test]
    fn versions_without_a_keyword() {
        let include = lookup(|name| name == "include").unwrap();
        assert!(include.is_newer_than(OpenSshVersion::new(8, 1)));
        assert!(!include.is_newer_than(OpenSshVersion::new(8, 2)));
        assert!(include.is_newer_than(OpenSshVersion::new(7, 9)));
        let methods = lookup(|name| name == "authenticationmethods").unwrap();
        assert!(methods.is_newer_than(OpenSshVersion::new(6, 1)));
        let port = lookup(|name| name == "port").unwrap();
        assert!(!port.is_newer_than(OpenSshVersion::new(1, 0)));
        assert!(lookup(|name| name == "debianbanner").is_none());
    }
}
