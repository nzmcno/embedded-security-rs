//! Rules for file systems whose content comes from another machine, and for FUSE.

use crate::entry::Options;
use crate::family::Family;
use crate::finding::{FindingKind, Severity};
use crate::place::Place;
use crate::special::{Emit, Facts};

use FindingKind as Kind;
use Severity::{High, Info, Low, Medium};

pub(crate) fn check(options: Options<'_>, facts: &Facts, emit: Emit<'_>) {
    match facts.family {
        Family::Nfs | Family::Nfs4 => nfs(options, facts, emit),
        Family::Smb | Family::Smb3 => smb(options, facts.family == Family::Smb3, emit),
        Family::Sshfs => {
            ssh(options, &mut *emit);
            fuse(options, emit);
        }
        Family::Fuse => fuse(options, emit),
        Family::NineP => nine_p(options, emit),
        Family::OtherNetwork => emit(Medium, Kind::NetworkNotJudged),
        Family::HostShare => emit(Info, Kind::HostShare),
        _ => {}
    }
}

/// Protection of the weakest entry in `sec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum NfsSecurity {
    /// Nothing, or user numbers without proof.
    None,
    /// A proof of identity, with or without integrity.
    Kerberos,
    Encrypted,
}

fn nfs(options: Options<'_>, facts: &Facts, emit: Emit<'_>) {
    // Without `sec`, client and server agree on one, and it can be `sys`.
    let mut security = NfsSecurity::None;
    if let Some(option) = options.last(&["sec"]) {
        security = NfsSecurity::Encrypted;
        let mut is_unclear = false;
        for flavor in option.text().split(b':', false) {
            let one = if flavor.is("krb5p") {
                NfsSecurity::Encrypted
            } else if flavor.is_any(&["krb5", "krb5i"]) {
                NfsSecurity::Kerberos
            } else {
                is_unclear |= !flavor.is_any(&["none", "null", "sys"]);
                NfsSecurity::None
            };
            security = security.min(one);
        }
        if is_unclear {
            emit(Medium, Kind::ValueUnclear);
        }
    }
    let mut has_tls = false;
    if let Some(option) = options.last(&["xprtsec"]) {
        has_tls = option.text().is_any(&["tls", "mtls"]);
        if !has_tls && !option.text().is("none") {
            emit(Medium, Kind::ValueUnclear);
        }
    }
    match (security, has_tls) {
        (NfsSecurity::None, false) => {
            // Whoever is on the way then supplies the programs of the device.
            let has_programs = matches!(facts.purpose, Place::Root | Place::System);
            let severity = if has_programs { High } else { Medium };
            emit(severity, Kind::NfsUnprotected);
        }
        (NfsSecurity::None, true) | (NfsSecurity::Kerberos, false) => {
            emit(Low, Kind::NfsPartlyProtected);
        }
        (NfsSecurity::Kerberos, true) | (NfsSecurity::Encrypted, _) => {}
    }
    nfs_version(options, facts.family == Family::Nfs4, &mut *emit);

    let is_last = |names: &[&str], weak: &[&str]| {
        options
            .last(names)
            .is_some_and(|option| option.name.is_any(weak))
    };
    let is_udp = options
        .last(&["udp", "tcp", "rdma", "proto"])
        .is_some_and(|option| option.name.is("udp") || option.text().is_any(&["udp", "udp6"]));
    let has_local_locks = options
        .last(&["local_lock"])
        .is_some_and(|option| !option.text().is("none"));
    if is_udp
        || has_local_locks
        || is_last(&["soft", "softerr", "hard"], &["soft", "softerr"])
        || is_last(&["lock", "nolock"], &["nolock"])
    {
        emit(Low, Kind::NfsUnreliable);
    }
    if is_last(&["resvport", "noresvport"], &["noresvport"]) {
        emit(Low, Kind::NfsUnprivilegedPort);
    }
}

fn nfs_version(options: Options<'_>, is_version_4: bool, emit: Emit<'_>) {
    let names = [
        "vers", "nfsvers", "v2", "v3", "v4", "v4.0", "v4.1", "v4.2",
    ];
    let Some(option) = options.last(&names) else {
        if !is_version_4 {
            emit(Low, Kind::NfsVersion);
        }
        return;
    };
    let value = option.text();
    if option.name.is_any(&["v2", "v3"]) || value.is_any(&["2", "3"]) {
        emit(Low, Kind::NfsVersion);
    } else if !option.name.starts_with("v4") && !value.is_any(&["4", "4.0", "4.1", "4.2"]) {
        emit(Medium, Kind::ValueUnclear);
    }
}

fn smb(options: Options<'_>, is_version_3: bool, emit: Emit<'_>) {
    if options.has(&["guest"]) {
        emit(Medium, Kind::SmbGuest);
    }
    let mut can_encrypt = true;
    match options.last(&["vers"]) {
        Some(option) if option.text().is_any(&["1", "1.0"]) => {
            can_encrypt = false;
            emit(Medium, Kind::SmbVersionOld);
        }
        // Encryption came with version 3.
        Some(option) if option.text().is_any(&["2", "2.0", "2.1"]) => can_encrypt = false,
        Some(option)
            if option
                .text()
                .is_any(&["3", "3.0", "3.0.2", "3.02", "3.1.1", "3.11"]) => {}
        None if is_version_3 => {}
        Some(option) if !option.text().is("default") => emit(Medium, Kind::ValueUnclear),
        _ => emit(Low, Kind::SmbVersionOpen),
    }
    let mut has_signing_login = false;
    if let Some(option) = options.last(&["sec"]) {
        let login = option.text();
        if login.is_any(&["none", "ntlm", "ntlmi", "lanman", "lanmani"]) {
            emit(Medium, Kind::SmbLoginWeak);
        } else if login.is_any(&["krb5i", "ntlmv2i", "ntlmsspi"]) {
            has_signing_login = true;
        } else if !login.is_any(&["krb5", "ntlmv2", "ntlmssp"]) {
            emit(Medium, Kind::ValueUnclear);
        }
    }
    if !(can_encrypt && options.has(&["seal"])) {
        emit(Low, Kind::SmbNotEncrypted);
        if !has_signing_login && !options.has(&["sign"]) {
            emit(Low, Kind::SmbNotSigned);
        }
    }
    let is_unchecked = options
        .last(&["perm", "noperm"])
        .is_some_and(|option| option.name.is("noperm"));
    if is_unchecked && !options.has(&["multiuser"]) {
        emit(Medium, Kind::SmbNoPermissions);
    }
    let mut is_open = false;
    for name in ["file_mode", "dir_mode"] {
        if let Some(option) = options.last(&[name]) {
            match option.text().octal() {
                Some(mode) => is_open |= mode & 0o002 != 0,
                None => emit(Medium, Kind::ValueUnclear),
            }
        }
    }
    if is_open {
        emit(Medium, Kind::MaskOpen);
    }
}

/// Options of ssh in any letter case. For a repeated one ssh uses the first, sshfs
/// may add its own, so here the weakest counts.
fn ssh(options: Options<'_>, emit: Emit<'_>) {
    let mut is_unchecked = false;
    let mut is_first_use = false;
    let mut is_bypassed = false;
    let mut is_unclear = false;
    for option in options.iter() {
        let value = option.text();
        if option.name.is_ignoring_case("stricthostkeychecking") {
            if value.is_ignoring_case("no") || value.is_ignoring_case("off") {
                is_unchecked = true;
            } else if value.is_ignoring_case("accept-new") {
                is_first_use = true;
            } else {
                is_unclear |= !value.is_ignoring_case("yes") && !value.is_ignoring_case("ask");
            }
        } else if option.name.is_ignoring_case("userknownhostsfile") {
            is_unchecked |= value.is("/dev/null");
        } else if option.name.is_any(&["directport", "vsock", "passive"])
            || (option.name.is("ssh_protocol") && value.is("1"))
        {
            is_bypassed = true;
        }
    }
    if is_unchecked {
        emit(Medium, Kind::HostKeyNotChecked);
    } else if is_first_use {
        emit(Low, Kind::HostKeyFirstUse);
    }
    if is_bypassed {
        emit(Medium, Kind::SshBypassed);
    }
    if is_unclear {
        emit(Medium, Kind::ValueUnclear);
    }
}

fn fuse(options: Options<'_>, emit: Emit<'_>) {
    if options.has(&["allow_other"]) {
        let severity = if options.has(&["default_permissions"]) {
            Low
        } else {
            Medium
        };
        emit(severity, Kind::AllowOther);
    }
}

fn nine_p(options: Options<'_>, emit: Emit<'_>) {
    match options.last(&["trans"]) {
        None => emit(Medium, Kind::NinePUnprotected),
        Some(option) if option.text().is_any(&["tcp", "rdma"]) => {
            emit(Medium, Kind::NinePUnprotected);
        }
        Some(option)
            if option
                .text()
                .is_any(&["unix", "fd", "virtio", "vsock", "usbg"]) => {}
        Some(_) => emit(Medium, Kind::ValueUnclear),
    }
    if let Some(option) = options.last(&["access"]) {
        let access = option.text();
        if access.is("any") {
            emit(Low, Kind::NinePSharedAccess);
        } else if !access.is_any(&["user", "client"])
            && !access.is_all(|byte| byte.is_ascii_digit())
        {
            emit(Medium, Kind::ValueUnclear);
        }
    }
}
