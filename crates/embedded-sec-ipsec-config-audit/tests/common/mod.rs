//! Findings as short texts, to compare with lists written by hand.

// Each test file uses a part of this module.
#![allow(dead_code)]

use embedded_sec_ipsec_config_audit::{audit, Findings, Format, Policy, Source, Version};

/// A `swanctl.conf` without any finding.
pub const SWANCTL: &str = "\
connections {
  gateway {
    version = 2
    remote_addrs = gw.example
    proposals = aes256gcm16-prfsha384-ecp384
    local {
      auth = pubkey
      certs = device.pem
    }
    remote {
      auth = pubkey
      id = gw.example
      revocation = strict
    }
    children {
      net {
        remote_ts = 10.0.0.0/16
        esp_proposals = aes256gcm16-ecp384
        start_action = trap
      }
    }
  }
}
";

/// An `ipsec.conf` without any finding, up to the end of a connection.
pub const IPSEC: &str = "\
config setup
  strictcrlpolicy=yes
conn gateway
  auto=route
  keyexchange=ikev2
  leftcert=device.pem
  right=gw.example
  rightid=gw.example
  rightsubnet=10.0.0.0/16
  ike=aes256gcm16-prfsha384-ecp384!
  esp=aes256gcm16-ecp384!
";

/// A `strongswan.conf` without any finding, inside of its only section.
pub const CHARON: &str = "\
charon {
  user = ipsec
";

/// The newest version, whose defaults are the best.
pub const fn newest() -> Policy {
    Policy::new().with_version(Version::new(6, 2, 0))
}

pub fn run(sources: &[(Format, &str)], policy: Policy) -> Findings<64> {
    let sources: Vec<Source<'_>> = sources
        .iter()
        .map(|(format, text)| Source::new(*format, text.as_bytes()))
        .collect();
    let findings = audit(&sources, &policy);
    assert_eq!(findings.dropped(), 0);
    findings
}

/// For example `high IPS-INCLUDE 2`: severity, code and line. `-` if there is no
/// place.
pub fn list(sources: &[(Format, &str)], policy: Policy) -> Vec<String> {
    run(sources, policy)
        .iter()
        .map(|finding| {
            let line = match finding.place {
                Some(place) => place.line.to_string(),
                None => String::from("-"),
            };
            format!("{} {} {line}", finding.severity, finding.kind.code())
        })
        .collect()
}

/// `SWANCTL` with one line replaced. An empty text removes it, and keeps the count of
/// lines.
#[track_caller]
pub fn swanctl(line: usize, text: &str) -> String {
    replace(SWANCTL, line, text)
}

#[track_caller]
pub fn replace(base: &str, line: usize, text: &str) -> String {
    let mut lines: Vec<&str> = base.lines().collect();
    lines[line - 1] = text;
    lines.join("\n") + "\n"
}

/// Compares the findings for `SWANCTL` with one line replaced.
#[track_caller]
pub fn check_swanctl(policy: Policy, cases: &[(usize, &str, &[&str])]) {
    for (line, text, expected) in cases {
        let config = swanctl(*line, text);
        let found = list(&[(Format::Swanctl, config.as_str())], policy);
        assert_eq!(found, *expected, "{text}");
    }
}

/// Compares the findings for `IPSEC` with one line replaced.
#[track_caller]
pub fn check_ipsec(policy: Policy, cases: &[(usize, &str, &[&str])]) {
    for (line, text, expected) in cases {
        let config = replace(IPSEC, *line, text);
        let found = list(&[(Format::IpsecConf, config.as_str())], policy);
        assert_eq!(found, *expected, "{text}");
    }
}

/// Audits each text alone.
#[track_caller]
pub fn check_alone(format: Format, policy: Policy, cases: &[(&str, &[&str])]) {
    for (text, expected) in cases {
        assert_eq!(list(&[(format, *text)], policy), *expected, "{text}");
    }
}
