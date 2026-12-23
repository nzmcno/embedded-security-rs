//! No output contains a part of a name, address, path, secret or other value.

use embedded_sec_ipsec_config_audit::{audit, Findings, Format, Policy, Source};
use std::collections::BTreeSet;

const SWANCTL: &str = "connections {
  branch-office-7 : missing-template {
    version = surprise-digit
    remote_addrs = intranet-gate.example,203.0.113.77
    proposals = aes256-sha256-weirdcurve9
    ppk_id = quantum-label-3
    unlisted-option = unlisted-value
    local-first {
      auth = eap-strange9
      id = traveller@headquarters.example
      certs = /tmp/company-leaf.pem
    }
    remote-first {
      auth = rsa-1024-sha1-otherword
      cacerts = /tmp/company-root.pem
    }
    children {
      warehouse-lan {
        local_ts = 203.0.113.0/99
        updown = /tmp/private-hook
        start_action = whenever9
      }
    }
  }
}
secrets {
  ike-branch {
    secret = \"correct-horse-9\"
    id-1 = traveller@headquarters.example
  }
  eap-hidden {
    secret = 0xFEDCBA98765432100
  }
  strange-kind {
    secret = 0sQUJDREVGR0hJSktM
  }
}
include /srv/site-policy/*.conf
unused-section {
}
";

const STRONGSWAN: &str = "charon {
  user = service-account
  load = plugin-of-owner
  cookie_threshold = surprise-digit
  hash_and_url = surprise-digit
  filelog {
    /tmp/private-trace.txt {
      ike = surprise-digit
      default = 4
    }
  }
  plugins {
    vici {
      socket = tcp://intranet-gate.example:4502
    }
    sql {
      database = mysql://traveller:correct-horse-9@203.0.113.77/ledger
    }
    unlisted-plugin {
      unlisted-option = unlisted-value
    }
  }
}
";

const IPSEC: &str = "config setup
  charondebug=\"weirdpart 4\"
  strictcrlpolicy=surprise-digit
conn branch-office-7
  auto=surprise-digit
  also=missing-template
  left=203.0.113.77
  leftcert=/tmp/company-leaf.pem
  right=%intranet-gate.example
  rightid=\"C=CH, O=headquarters, CN=traveller
  rightauth=eap-strange9
  leftsubnet=203.0.113.0/99
  ike=aes256-sha256-weirdcurve9
  unlisted-option=unlisted-value
branch-line-without-section
include /srv/site-policy/*.conf
";

const SECRETS: &str = "203.0.113.77 intranet-gate.example : PSK \"correct-horse-9\"
traveller@headquarters.example : EAP correct-horse-9
: RSA /tmp/company-leaf.pem \"correct-horse-9\"
: strange-kind 0xFEDCBA98765432100
203.0.113.77 :PSK 0sQUJDREVGR0hJSktM
include /srv/site-policy/*.secrets
";

const VALUES: [&str; 31] = [
    "branch-office-7",
    "missing-template",
    "surprise-digit",
    "intranet-gate.example",
    "203.0.113.77",
    "203.0.113.0/99",
    "weirdcurve9",
    "quantum-label-3",
    "unlisted-option",
    "unlisted-value",
    "unlisted-plugin",
    "strange9",
    "traveller@headquarters.example",
    "headquarters",
    "/tmp/company-leaf.pem",
    "/tmp/company-root.pem",
    "otherword",
    "warehouse-lan",
    "/tmp/private-hook",
    "whenever9",
    "correct-horse-9",
    "FEDCBA98765432100",
    "strange-kind",
    "QUJDREVGR0hJSktM",
    "/srv/site-policy/",
    "unused-section",
    "service-account",
    "plugin-of-owner",
    "/tmp/private-trace.txt",
    "weirdpart",
    "branch-line-without-section",
];

/// Every run of 8 characters of the values.
fn forbidden() -> Vec<&'static str> {
    // All values are ASCII.
    VALUES
        .into_iter()
        .flat_map(|value| (8..=value.len()).map(move |end| &value[end - 8..end]))
        .collect()
}

fn output(findings: &Findings<96>) -> String {
    let mut output = format!("{findings:?}\n");
    for finding in findings.iter() {
        output += &format!("{finding}\n{finding:?}\n{}\n", finding.kind.code());
    }
    output
}

/// Audits all texts and searches the output. Many give the same one, which is
/// searched once.
fn assert_nothing_leaks(format: Format, texts: impl Iterator<Item = Vec<u8>>) {
    let policy = Policy::new();
    let outputs: BTreeSet<String> = texts
        .map(|text| output(&audit(&[Source::new(format, &text)], &policy)))
        .collect();
    assert!(!outputs.is_empty());
    let forbidden = forbidden();
    for output in &outputs {
        for run in &forbidden {
            assert!(!output.contains(run), "{run:?} in {output:?}");
        }
    }
}

const TEXTS: [(Format, &str); 4] = [
    (Format::Swanctl, SWANCTL),
    (Format::Strongswan, STRONGSWAN),
    (Format::IpsecConf, IPSEC),
    (Format::IpsecSecrets, SECRETS),
];

#[test]
fn intact_and_truncated() {
    for (format, text) in TEXTS {
        let text = text.as_bytes();
        assert_nothing_leaks(format, (0..=text.len()).map(|end| text[..end].to_vec()));
        // Lines that begin in the middle of a value.
        assert_nothing_leaks(format, (0..text.len()).map(|start| text[start..].to_vec()));
    }
}

#[test]
fn damaged() {
    for (format, text) in TEXTS {
        for byte in [b'\n', b' ', b'#', b'=', b':', b'"', b'{', b'}', b'\\', 0, 0xFF] {
            assert_nothing_leaks(
                format,
                (0..text.len()).map(|index| {
                    let mut damaged = text.as_bytes().to_vec();
                    damaged[index] = byte;
                    damaged
                }),
            );
        }
    }
}

#[test]
fn text_of_another_format() {
    for (format, _) in TEXTS {
        assert_nothing_leaks(
            format,
            TEXTS.into_iter().map(|(_, text)| text.as_bytes().to_vec()),
        );
    }
}

#[test]
fn the_name_of_a_section_around_a_text() {
    let source = Source::new(Format::Strongswan, b"a = b\n").within("branch-office-7");
    let text = output(&audit(&[source], &Policy::new()));
    assert!(!text.contains("branch-office"));
}
