//! Values that the documentation lists.

use crate::policy::Policy;
use crate::settings::Form;
use crate::text::Text;

/// A dialect of the protocol, the older the smaller.
pub(crate) type Dialect = u8;

pub(crate) const NT1: Dialect = 5;
const SMB2_02: Dialect = 10;
const SMB2_10: Dialect = 11;
pub(crate) const SMB3_00: Dialect = 20;
const SMB3_02: Dialect = 21;
const SMB3_11: Dialect = 22;

/// `None` if the value is not documented.
pub(crate) fn flag(value: Text<'_>) -> Option<bool> {
    if is_one_of(value, &["yes", "true", "1"]) {
        Some(true)
    } else if is_one_of(value, &["no", "false", "0"]) {
        Some(false)
    } else {
        None
    }
}

/// The dialect that a value means as the lowest and as the highest one.
pub(crate) fn protocol(value: Text<'_>) -> Option<(Dialect, Dialect)> {
    const NAMES: [(&str, Dialect, Dialect); 15] = [
        // Not documented. As the lowest one, it allows everything.
        ("default", 0, SMB3_11),
        ("core", 1, 1),
        ("coreplus", 2, 2),
        ("core+", 2, 2),
        ("lanman1", 3, 3),
        ("lanman2", 4, 4),
        ("nt1", NT1, NT1),
        ("smb2", SMB2_02, SMB2_10),
        ("smb2_02", SMB2_02, SMB2_02),
        ("smb2_10", SMB2_10, SMB2_10),
        ("smb3", SMB3_00, SMB3_11),
        ("smb3_00", SMB3_00, SMB3_00),
        ("smb3_02", SMB3_02, SMB3_02),
        ("smb3_11", SMB3_11, SMB3_11),
        // Not documented, but the meaning is clear. SMB2_22, SMB2_24 and SMB3_10,
        // removed in Samba 4.15, are missing on purpose.
        ("smb1", NT1, NT1),
    ];
    NAMES
        .iter()
        .find(|(name, _, _)| is_one_of(value, &[*name]))
        .map(|(_, lowest, highest)| (*lowest, *highest))
}

/// Whether `ntlm auth` allows NTLMv1 for everybody.
pub(crate) fn allows_ntlmv1(value: Text<'_>) -> Option<bool> {
    if is_one_of(value, &["ntlmv1-permitted"]) {
        Some(true)
    } else if is_one_of(value, &["disabled", "ntlmv2-only", "mschapv2-and-ntlmv2-only"]) {
        Some(false)
    } else {
        flag(value)
    }
}

/// Whether a value for encryption leaves the client no choice.
pub(crate) fn requires_encryption(value: Text<'_>, is_samba: bool) -> bool {
    is_one_of(value, &["mandatory"]) || (is_samba && is_one_of(value, &["required"]))
}

/// Whether a value for encryption refuses it.
pub(crate) fn is_off(value: Text<'_>) -> bool {
    is_one_of(value, &["off", "disabled"])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transport {
    Tcp,
    Nbt,
    Quic,
}

impl Transport {
    pub(crate) const fn usual_port(self) -> u32 {
        match self {
            Self::Tcp => 445,
            Self::Nbt => 139,
            Self::Quic => 443,
        }
    }
}

/// An entry of `server smb transports` or `smb ports`.
pub(crate) fn transport(word: Text<'_>) -> Option<(Transport, u32)> {
    let word = word.without_prefix(b'+');
    let is_port = |port: &u32| (1..=65_535).contains(port);
    if let Some(port) = word.number().filter(is_port) {
        let transport = if port == 139 {
            Transport::Nbt
        } else {
            Transport::Tcp
        };
        return Some((transport, port));
    }
    let (name, port) = word.cut(b':');
    let transport = if name.is("tcp") {
        Transport::Tcp
    } else if name.is("nbt") {
        Transport::Nbt
    } else if name.is("quic") {
        Transport::Quic
    } else {
        return None;
    };
    match port {
        None => Some((transport, transport.usual_port())),
        Some(port) => port
            .number()
            .filter(is_port)
            .map(|port| (transport, port)),
    }
}

/// Whether the documentation lists the value for this kind of setting.
pub(crate) fn is_valid(form: Form, value: Text<'_>, policy: &Policy<'_>) -> bool {
    let is_samba = policy.is_samba();
    let one_of = |values: &[&str]| is_one_of(value, values);
    match form {
        Form::Octal | Form::Number | Form::Anonymous if value.has_quotes() => false,
        Form::Flag => flag(value).is_some(),
        Form::Octal => value.octal().is_some_and(|mode| mode <= 0o7777),
        Form::Number => value.number().is_some(),
        // ksmbd has no SMB1.
        Form::Protocol => protocol(value).is_some_and(|(low, _)| is_samba || low > NT1),
        Form::Signing => one_of(&["default", "auto", "mandatory", "disabled"]),
        Form::Encryption if is_samba => one_of(&[
            "default",
            "off",
            "if_required",
            "desired",
            "required",
            "enabled",
            "auto",
            "mandatory",
            "disabled",
        ]),
        Form::Encryption => one_of(&["auto", "mandatory", "disabled"]),
        Form::Ntlm => allows_ntlmv1(value).is_some(),
        Form::Guests if is_samba => one_of(&["never", "bad user", "bad password", "bad uid"]),
        Form::Guests => one_of(&["never", "bad user"]),
        Form::Anonymous => value.number().is_some_and(|level| level <= 2),
        Form::LdapSsl => one_of(&["off", "start tls"]),
        Form::Security => one_of(&["auto", "user", "domain", "ads", "share", "server"]),
        Form::Role => one_of(&[
            "auto",
            "standalone",
            "standalone server",
            "member server",
            "classic primary domain controller",
            "classic backup domain controller",
            "domain controller",
            "active directory domain controller",
            "ipa primary domain controller",
        ]),
        Form::Backend => ["smbpasswd", "tdbsam", "ldapsam", "samba_dsdb", "ipasam"]
            .iter()
            .any(|name| value.starts_with(name)),
        Form::ConfigBackend => one_of(&["file", "registry"]),
        Form::Ports => value.words().all(|word| transport(word).is_some()),
        Form::Any | Form::Command | Form::RootCommand => true,
    }
}

/// A word in quotes is another word: neither program removes them here.
fn is_one_of(value: Text<'_>, values: &[&str]) -> bool {
    !value.has_quotes() && values.iter().any(|known| value.is(known))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Program;

    fn text(text: &str) -> Text<'_> {
        Text::new(text.as_bytes())
    }

    #[test]
    fn flags() {
        for yes in ["yes", "YES", "True", "1"] {
            assert_eq!(flag(text(yes)), Some(true), "{yes}");
        }
        for no in ["no", "False", "0"] {
            assert_eq!(flag(text(no)), Some(false), "{no}");
        }
        for bad in ["", "on", "off", "y", "yes # no", "2", "\"yes\"", "\"no\""] {
            assert_eq!(flag(text(bad)), None, "{bad}");
        }
    }

    #[test]
    fn protocols() {
        let lowest = |name| protocol(text(name)).map(|(lowest, _)| lowest);
        let highest = |name| protocol(text(name)).map(|(_, highest)| highest);
        assert!(lowest("NT1") <= Some(NT1) && lowest("smb2") > Some(NT1));
        assert!(highest("SMB2") < Some(SMB3_00) && highest("SMB3") > lowest("SMB3"));
        assert_eq!(highest("SMB3"), highest("SMB3_11"));
        assert!(lowest("CORE+") < Some(NT1) && lowest("default") < Some(NT1));
        assert_eq!(protocol(text("\"SMB3\"")), None);
        assert_eq!(protocol(text("SMB2_24")), None);
        assert_eq!(protocol(text("")), None);
    }

    #[test]
    fn transports() {
        for (word, expected) in [
            ("445", Some((Transport::Tcp, 445))),
            ("139", Some((Transport::Nbt, 139))),
            ("tcp", Some((Transport::Tcp, 445))),
            ("+quic", Some((Transport::Quic, 443))),
            ("tcp:1445", Some((Transport::Tcp, 1445))),
            ("0", None),
            ("65536", None),
            ("tcp:", None),
            ("udp", None),
        ] {
            assert_eq!(transport(text(word)), expected, "{word}");
        }
    }

    #[test]
    fn values_of_each_program() {
        let samba = Policy::new(Program::Samba(None), &[], &[]);
        let ksmbd = Policy::new(Program::Ksmbd(None), &[], &[]);
        for (form, value, in_samba, in_ksmbd) in [
            (Form::Protocol, "NT1", true, false),
            (Form::Protocol, "SMB2_10", true, true),
            (Form::Encryption, "required", true, false),
            (Form::Encryption, "mandatory", true, true),
            (Form::Guests, "Bad User", true, true),
            (Form::Guests, "bad password", true, false),
            (Form::Ntlm, "yes", true, true),
            (Form::Ntlm, "ntlmv1", false, false),
            (Form::Guests, "\"never\"", false, false),
            (Form::Octal, "0755", true, true),
            (Form::Octal, "\"0755\"", false, false),
            (Form::Octal, "17777", false, false),
            (Form::Anonymous, "3", false, false),
            (Form::Ports, "445 139", true, true),
            (Form::Ports, "445 udp", false, false),
            (Form::Ports, "", true, true),
            (Form::Backend, "tdbsam:/etc/samba/x.tdb", true, true),
            (Form::Any, "anything", true, true),
        ] {
            assert_eq!(is_valid(form, text(value), &samba), in_samba, "{value}");
            assert_eq!(is_valid(form, text(value), &ksmbd), in_ksmbd, "{value}");
        }
    }
}
