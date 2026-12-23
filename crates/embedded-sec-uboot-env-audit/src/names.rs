//! What a variable is for, judged by its name.

use crate::bytes::{contains_ignore_case, starts_with_ignore_case};

/// A variable whose value U-Boot runs as commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Root {
    /// `preboot`, before the autoboot countdown.
    Preboot,
    /// `bootcmd`.
    Bootcmd,
    /// Only after failed boots or tests, on a key or button, or from `pxe`, `fastboot` or `bootm`
    /// if U-Boot is built for it.
    Conditional,
    /// `bootmenu_N`, which has a title before the first `=`.
    MenuEntry,
}

pub(crate) fn root(name: &[u8]) -> Option<Root> {
    match name {
        b"preboot" => Some(Root::Preboot),
        b"bootcmd" => Some(Root::Bootcmd),
        b"altbootcmd"
        | b"menucmd"
        | b"failbootcmd"
        | b"localcmd"
        | b"fastboot_bootcmd"
        | b"fdt_fixup" => Some(Root::Conditional),
        _ if name.starts_with(b"button_cmd_") => Some(Root::Conditional),
        _ if name.starts_with(b"bootmenu_") && is_number(name, b"bootmenu_".len()) => {
            Some(Root::MenuEntry)
        }
        _ => None,
    }
}

fn is_number(name: &[u8], from: usize) -> bool {
    name.get(from..)
        .is_some_and(|rest| !rest.is_empty() && rest.iter().all(u8::is_ascii_digit))
}

/// `true` for a name that suggests boot commands, for `setenv` in a script.
pub(crate) fn is_boot_command(name: &[u8]) -> bool {
    root(name).is_some() || name.starts_with(b"bootcmd")
}

/// `true` for a name that suggests kernel arguments.
pub(crate) fn is_arguments(name: &[u8]) -> bool {
    contains_ignore_case(name, b"args")
}

pub(crate) fn is_network_setting(name: &[u8]) -> bool {
    matches!(
        name,
        b"serverip"
            | b"serverip6"
            | b"ipaddr"
            | b"ip6addr"
            | b"gatewayip"
            | b"gatewayip6"
            | b"tftpserverip"
            | b"httpserverip"
            | b"dnsip"
            | b"dnsip2"
            | b"ncip"
            | b"rootpath"
    )
}

/// `true` for a setting whose value is judged and therefore must be readable.
pub(crate) fn is_judged_setting(name: &[u8]) -> bool {
    matches!(
        name,
        b"bootdelay"
            | b"verify"
            | b"autostart"
            | b"stdin"
            | b"stdout"
            | b"stderr"
            | b"boot_targets"
            | b".flags"
            | b".callbacks"
    ) || is_stop_string(name)
}

/// `bootstopkey`, `bootdelaykey` and their variants.
pub(crate) fn is_stop_string(name: &[u8]) -> bool {
    name.starts_with(b"bootstopkey") || name.starts_with(b"bootdelaykey")
}

/// `true` if the name suggests a secret.
pub(crate) fn is_secret(name: &[u8]) -> bool {
    const PARTS: [&[u8]; 9] = [
        b"passw",
        b"passphrase",
        b"psk",
        b"secret",
        b"token",
        b"credential",
        b"private",
        b"privkey",
        b"wpa",
    ];
    const WORDS: [&[u8]; 6] = [b"pass", b"pw", b"pwd", b"pin", b"key", b"auth"];
    const HARMLESS_KEYS: [&[u8]; 2] = [b"menukey", b"hotkey"];

    if is_stop_string(name) {
        return false;
    }
    let ends_with_key = name
        .len()
        .checked_sub(3)
        .and_then(|at| name.get(at..))
        .is_some_and(|end| end.eq_ignore_ascii_case(b"key"));
    PARTS.iter().any(|part| contains_ignore_case(name, part))
        || name
            .split(|byte| !byte.is_ascii_alphanumeric())
            .any(|word| WORDS.iter().any(|known| word.eq_ignore_ascii_case(known)))
        || (ends_with_key
            && !HARMLESS_KEYS
                .iter()
                .any(|known| name.eq_ignore_ascii_case(known)))
}

/// `true` if the value itself shows that it holds a secret: a private key in PEM form, or a URL
/// with a password.
pub(crate) fn is_secret_value(value: &[u8]) -> bool {
    contains_ignore_case(value, b"PRIVATE KEY-----") || has_url_password(value)
}

fn has_url_password(value: &[u8]) -> bool {
    value.windows(3).enumerate().any(|(at, window)| {
        if window != b"://" {
            return false;
        }
        let rest = value.get(at.saturating_add(3)..).unwrap_or(&[]);
        let authority = rest
            .split(|&byte| matches!(byte, b'/' | b' ' | b'\t' | b'\n' | b'\'' | b'"' | b';'))
            .next()
            .unwrap_or(&[]);
        let user_info = authority
            .iter()
            .rposition(|&byte| byte == b'@')
            .and_then(|end| authority.get(..end));
        user_info.is_some_and(|text| text.contains(&b':'))
    })
}

/// `true` for a boot target that uses the network.
pub(crate) fn is_network_target(target: &[u8]) -> bool {
    [&b"pxe"[..], b"dhcp", b"net", b"eth", b"tftp", b"http"]
        .iter()
        .any(|start| starts_with_ignore_case(target, start))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots() {
        assert_eq!(root(b"bootcmd"), Some(Root::Bootcmd));
        assert_eq!(root(b"bootmenu_0"), Some(Root::MenuEntry));
        assert_eq!(root(b"bootmenu_delay"), None);
        assert_eq!(root(b"bootmenu_"), None);
        assert_eq!(root(b"button_cmd_0_name"), Some(Root::Conditional));
        assert_eq!(root(b"bootcmd_mmc0"), None);
        assert!(is_boot_command(b"bootcmd_mmc0"));
        assert!(!is_boot_command(b"bootdelay"));
    }

    #[test]
    fn secrets_by_name() {
        for name in [
            &b"wifi_psk"[..],
            b"adminPassword",
            b"api-token",
            b"WPA_KEY",
            b"user.pw",
            b"authkey",
            b"ca_key",
        ] {
            assert!(is_secret(name), "{name:?}");
        }
        for name in [
            &b"bootcmd"[..],
            b"keyboard",
            b"pinmux",
            b"menukey",
            b"bootstopkey",
            b"bootstopkeysha256",
            b"compass",
            b"",
        ] {
            assert!(!is_secret(name), "{name:?}");
        }
    }

    #[test]
    fn secrets_by_value() {
        // Split, so that secret scanners do not take this header line for a key.
        let header = concat!("-----BEGIN ", "EC PRIVATE KEY-----");
        assert!(is_secret_value(header.as_bytes()));
        assert!(is_secret_value(b"wget http://user:SYNTHETIC@192.0.2.1/x"));
        assert!(!is_secret_value(b"http://192.0.2.1:8080/x@y"));
        assert!(!is_secret_value(b"http://user@192.0.2.1/x"));
        assert!(!is_secret_value(b"://"));
    }

    #[test]
    fn network_targets() {
        for target in [&b"pxe"[..], b"dhcp", b"ethernet", b"DHCP"] {
            assert!(is_network_target(target));
        }
        assert!(!is_network_target(b"mmc0"));
    }
}
