//! No output contains a path, an address, a name, a key, a token or a comment.

use embedded_sec_swupdate_config_audit::{
    audit_config, audit_description, Findings, Setup, Signatures, SwupdateVersion,
};
use std::collections::BTreeSet;

const CONFIG: &str = r#"# comment-about-customer
globals : {
  public-key-file = "/tmp/hidden/key.pem";
  forced-signer-name = "hidden-signer";
  gpgme-protocol = "hidden-method";
  no-downgrading = "hidden-release";
  bootloader = "hidden-loader";
  postupdatecmd = "/tmp/hidden/command";
  invented-name = "hidden-value-1";
};
suricatta = {
  url = "http://hidden-user:hidden-pass@hidden.example/";
  targettoken = "hidden-token-1";
  gatewaytoken = "hidden-token-2";
  ciphers = "RC4:hidden-cipher";
  sslkey = "pkcs11:token=hidden-slot?pin-value=73914628";
  auth = "hidden-login:hidden-word";
  auth_token = "Hidden-Line: hidden-token-3";
};
invented-area = { };
custom-http-headers = ( { name = "hidden-title"; value = "hidden-content"; } );
processes = ( { name = "hidden-program"; exec = "/tmp/hidden-binary"; } );
hidden-program = { user = "hidden-account"; };
"#;

const DESCRIPTION: &str = r##"/* comment-about-customer */
software = {
  version = "hidden-release";
  hardware-compatibility = [ "hidden-board", "#RE:hidden-regex" ];
  embedded-script = "hidden_lua()";
  hidden-group = {
    hidden-mode = {
      images = ( {
        filename = "hidden-image.ext4";
        type = "hidden-writer";
        device = "/dev/hidden-device";
        sha256 = "7391462873914628";
        aes-key = "8264193582641935";
        ivt = "5519273355192733";
        invented-name = "hidden-value-2";
        ref = "#./hidden-link";
      } );
      bootenv = ( { name = "hidden-varname"; value = "hidden-value-3"; } );
    };
  };
  invented-list = ( "hidden-value-4" );
};
"##;

/// Every run of 8 characters of the values that must not appear. No run may be a
/// part of a code, a message or a name of this crate.
fn forbidden() -> Vec<String> {
    let mut runs = Vec::new();
    for value in [
        "comment-about-customer",
        "/tmp/hidden/key.pem",
        "hidden-signer",
        "hidden-method",
        "hidden-release",
        "hidden-loader",
        "/tmp/hidden/command",
        "invented-name",
        "hidden-value-1",
        "hidden-user:hidden-pass@hidden.example",
        "hidden-token-1",
        "hidden-cipher",
        "hidden-slot",
        "73914628",
        "invented-area",
        "hidden-login:hidden-word",
        "hidden-line: hidden-token-3",
        "hidden-title",
        "hidden-content",
        "hidden-program",
        "/tmp/hidden-binary",
        "hidden-account",
        "hidden-board",
        "hidden-regex",
        "hidden_lua",
        "hidden-group",
        "hidden-mode",
        "hidden-image.ext4",
        "hidden-writer",
        "/dev/hidden-device",
        "7391462873914628",
        "8264193582641935",
        "5519273355192733",
        "hidden-link",
        "hidden-varname",
        "invented-list",
    ] {
        // All values are ASCII and in lower case.
        runs.extend((8..=value.len()).map(|end| value[end - 8..end].to_string()));
    }
    runs
}

fn output(findings: &Findings<64>) -> String {
    let mut output = format!("{findings:?}\n{findings:#?}\n");
    for finding in findings.iter() {
        output += &format!("{finding}\n{finding:?}\n{}\n", finding.kind.code());
    }
    output.to_ascii_lowercase()
}

/// Audits all texts as both kinds and searches the output. Many print the same, so
/// each distinct output is searched once.
fn assert_nothing_leaks(texts: impl Iterator<Item = Vec<u8>>) {
    let setup = Setup::new(Signatures::Unknown).with_version(SwupdateVersion::new(2025, 12, 0));
    let mut outputs = BTreeSet::new();
    for text in texts {
        outputs.insert(output(&audit_config(&text, setup)));
        outputs.insert(output(&audit_description(&text, setup)));
    }
    assert!(!outputs.is_empty());
    let forbidden = forbidden();
    for output in &outputs {
        for run in &forbidden {
            assert!(!output.contains(run.as_str()), "{run:?} in {output:?}");
        }
    }
}

#[test]
fn intact_and_truncated() {
    for text in [CONFIG, DESCRIPTION] {
        assert_nothing_leaks((0..=text.len()).map(|end| text.as_bytes()[..end].to_vec()));
    }
}

#[test]
fn damaged() {
    for text in [CONFIG, DESCRIPTION] {
        let damaged = (0..text.len()).flat_map(|index| {
            [b'\n', b'=', b'"', b'{', b')', b'\\', b' ', 0xFF].map(|byte| {
                let mut damaged = text.as_bytes().to_vec();
                damaged[index] = byte;
                damaged
            })
        });
        assert_nothing_leaks(damaged);
    }
}

#[test]
fn values_under_other_names() {
    for text in [CONFIG, DESCRIPTION] {
        let names: Vec<&str> = text
            .lines()
            .filter_map(|line| line.split_once(" = \""))
            .map(|(name, _)| name.trim_start())
            .collect();
        let texts = names.iter().flat_map(|from| {
            names.iter().map(move |to| {
                text.replace(&format!(" {from} = "), &format!(" {to} = "))
                    .into_bytes()
            })
        });
        assert_nothing_leaks(texts);
    }
}
