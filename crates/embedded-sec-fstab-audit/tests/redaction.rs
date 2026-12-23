//! Nothing of the input may appear in the output.

use embedded_sec_fstab_audit::{audit, Context, Findings, Reader};

/// Values that a file can hold. No part of 8 characters may be repeated.
const VALUES: [&str; 6] = [
    "Zq7Xw9Kv2Lm4",
    "198.51.100.77",
    "2001:db8:77:88::99",
    "/opt/qxz/7731-helper",
    "qxz-user%Wv5Rt8Yb",
    "0f1e2d3c-77aa-4b5c",
];

/// `%` stands for a value.
const LINES: [&str; 26] = [
    "% / ext4 defaults 0 1",
    "UUID=% /% ext4 rw,% 0 2",
    "/dev/% /media/% vfat uid=%,umask=%",
    "% /tmp tmpfs size=%,mode=%,nr_inodes=%",
    "/%/a /srv/% none bind,nosuid",
    "% /% % %",
    "% /% %=% % % %",
    "//%/% /mnt/% cifs username=%,password=%,vers=%,sec=%",
    "//%:%@%/% /mnt/% cifs credentials=/%,domain=%",
    "%:/% /mnt/% nfs sec=%,xprtsec=%,vers=%",
    "%@%:/% /mnt/% fuse.sshfs StrictHostKeyChecking=%,ssh_command=%",
    "% /mnt/% 9p trans=%,access=%,uname=%",
    "%:/ /mnt/% ceph name=%,secret=%",
    "o /etc overlay lowerdir=/%,upperdir=/%,workdir=/%",
    "/dev/% /usr ext4 verity.hashdevice=%,verity.roothash=%,verity.oncorruption=%",
    "% /proc proc hidepid=%,gid=%",
    "% /sys/kernel/debug debugfs mode=%,uid=%",
    "% none swap pri=%",
    "% /% ext4 context=\"%,%\",%",
    "% /%/../% ext4 ro",
    "# password=% %",
    "#//%:%@%/% /% cifs",
    "%",
    "% %",
    "% % ext4 password=%",
    "/dev/a /% ext4 user,suid,nosuid=%",
];

fn assert_silent(text: &[u8]) {
    let hints = VALUES.map(str::as_bytes);
    for reader in [Reader::Unknown, Reader::Systemd] {
        let context = Context::new(reader).with_removable(&hints);
        let findings: Findings<256> = audit(text, &context);
        let mut output = format!("{findings:?}");
        for finding in findings.iter() {
            output += &format!("{finding}\n");
        }
        let output = output.to_ascii_lowercase();
        for value in VALUES {
            let value = value.to_ascii_lowercase();
            for start in 0..=value.len() - 8 {
                let part = &value[start..start + 8];
                assert!(!output.contains(part), "{part}");
            }
        }
    }
}

fn with_values(value: &str) -> String {
    LINES.map(|line| line.replace('%', value)).join("\n")
}

#[test]
fn intact_text() {
    for value in VALUES {
        assert_silent(with_values(value).as_bytes());
        assert_silent(with_values(&format!("\"{value}\"")).as_bytes());
    }
}

#[test]
fn damaged_text() {
    for value in VALUES {
        // An open quotation mark, a blank, a NUL byte, a line break, odd escapes.
        for damaged in [
            format!("\"{value}"),
            format!("{value} {value}"),
            format!("{value}\0{value}"),
            format!("{value}\n{value}"),
            format!("{value}\\"),
            format!("\\054{value}\\040\\"),
        ] {
            assert_silent(with_values(&damaged).as_bytes());
        }
        let mut bytes = with_values(value).into_bytes();
        for byte in bytes.iter_mut().step_by(13) {
            *byte = 0xFF;
        }
        assert_silent(&bytes);
    }
}

#[test]
fn text_that_ends_early() {
    let text = with_values(VALUES[0]);
    for end in (0..text.len()).step_by(7) {
        assert_silent(&text.as_bytes()[..end]);
    }
}
