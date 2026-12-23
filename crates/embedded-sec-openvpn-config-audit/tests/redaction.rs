//! Secrets in the text are reported and never repeated.

mod common;

use common::{audit_text, check, client, found, key_header, newest, replace, CLIENT};
use embedded_sec_openvpn_config_audit::{audit, Findings, Version};

/// Findings if a block takes the place of `key client.key` in line 8.
fn with_key(content: &str) -> String {
    let block = format!("<key>\n{content}</key>\n");
    newest(&replace(CLIENT, "key client.key", &block))
}

#[test]
fn private_keys() {
    let plain = "medium PRIVATE-KEY-IN-TEXT 8";
    assert_eq!(with_key(&format!("{}QUJD\n", key_header("RSA "))), plain);
    assert_eq!(with_key("QUJD\n"), plain);
    let encrypted = "info ENCRYPTED-KEY-IN-TEXT 8";
    assert_eq!(with_key(&key_header("ENCRYPTED ")), encrypted);
    let older = format!("{}Proc-Type: 4,ENCRYPTED\nQUJD\n", key_header("RSA "));
    assert_eq!(with_key(&older), encrypted);

    let comment = format!("# {}", key_header(""));
    assert_eq!(client(&comment), "medium PRIVATE-KEY-IN-TEXT 14");
    let inside_cert = format!("<extra-certs>\n{}</extra-certs>", key_header(""));
    assert_eq!(client(&inside_cert), "medium PRIVATE-KEY-IN-TEXT 14");
}

#[test]
fn shared_keys_and_passwords() {
    let block = "<tls-crypt>\n00\n</tls-crypt>\n";
    let text = replace(CLIENT, "tls-crypt tc.key", block);
    assert_eq!(newest(&text), "low SHARED-KEY-IN-TEXT 10");
    let login = "<auth-user-pass>\nzulu\npassphrase\n</auth-user-pass>";
    assert_eq!(client(login), "medium PASSWORD-IN-TEXT 14, info PASSWORD-CACHED 14");
    // 2.5 does not accept the block, and the password is there all the same.
    let old = found(&audit_text(
        &format!("{CLIENT}{login}\npersist-key\ntls-version-min 1.2\n"),
        Some(Version::V2_5),
    ));
    assert_eq!(old, "medium PASSWORD-IN-TEXT 14, medium OPTION-REFUSED 14");
}

#[test]
fn passwords_in_other_options() {
    let password = "medium PASSWORD-IN-TEXT 14";
    check(
        client,
        &[
            (
                "http-proxy-option CUSTOM-HEADER Proxy-Authorization \"Basic zulu\"",
                password,
            ),
            ("http-proxy-option EXT1 \"proxy-authorization: zulu\"", password),
            ("http-proxy-option CUSTOM-HEADER Host zulu", "low NOT-JUDGED 14"),
            ("http-proxy-option AGENT zulu", ""),
            ("http-proxy-option VERSION", "medium OPTION-REFUSED 14"),
            ("setenv API_TOKEN zulu", password),
            ("setenv-safe Password zulu", password),
            ("setenv ALLOW_PASSWORD_SAVE 0", ""),
            ("setenv NAME zulu", ""),
        ],
    );
}

#[test]
fn output_never_repeats_the_input() {
    let secrets = [
        "zuluhost.example",
        "zulupassword",
        "zuluuser",
        "/zulu/path",
        "enVsdWtleQ",
    ];
    let [host, password, user, path, key] = secrets;
    let header = key_header("");
    let text = format!(
        "client
remote {host} 1194
http-proxy {host} 8080 {path} basic
{user} {password}
auth-token {password}
http-proxy-option CUSTOM-HEADER Cookie {password}
setenv LOGIN_TOKEN {password}
cipher {user}
management {host} 7505
up \"{path} {password}\"
push \"echo {password}\"
<key>
{header}{key}
</key>
<auth-user-pass>
{user}
{password}
</auth-user-pass>
"
    );
    for end in 0..=text.len() {
        let part = text.as_bytes().get(..end).unwrap_or_default();
        let findings: Findings<64> = audit(part, None);
        let mut output = format!("{findings:?}");
        for finding in findings.iter() {
            output += &finding.to_string();
        }
        for secret in secrets {
            assert!(!output.contains(secret), "{end}");
        }
    }
}
