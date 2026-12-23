//! Property tests: no panic, bounded output and basic invariants for arbitrary input.

mod common;

use common::*;
use embedded_sec_uboot_env_audit::{
    audit_image, audit_text, inspect_image, Context, FindingKind, Layout, Report, Variables,
    MAX_FINDINGS,
};
use proptest::collection::vec;
use proptest::prelude::*;

fn check(report: &Report<'_>) {
    let findings = report.findings();
    assert!(findings.len() <= MAX_FINDINGS);
    assert_eq!(findings.iter().count(), findings.len());
    assert_eq!(
        findings.highest_severity(),
        findings.iter().map(|found| found.severity).max()
    );
    for (index, found) in findings.iter().enumerate() {
        assert!(!findings.iter().skip(index + 1).any(|other| other == found));
        assert!(!format!("{found}").contains('\n'));
    }
    if findings.dropped() > 0 || has(report, FindingKind::NoVariables) {
        assert!(report.is_incomplete());
    }
}

/// Pieces that exercise the lexer, the walk and the argument checks.
fn fragments() -> impl Strategy<Value = Vec<u8>> {
    let pieces: Vec<&'static str> = vec![
        "bootcmd=", "preboot=", "bootargs=", "a=", "b=", "bootdelay=", "run a", "run b", "run ${a}",
        "run a${b}", "${a}", "$b", "$(a)", "${", "setenv a ", "setenv bootargs ", "setenv bootcmd ",
        "env ", "env set ", "if ", "then ", "fi", "for i in ", "do ", "done", "&&", "||", ";", "#",
        "'", "\"", "\\", " ", "\n", "\r\n", "=", "-- ", "root=", "init=", "rw ", "dhcp", "bootm ",
        "0x1#c", "-----BEGIN ", "-----END ", "Environment size:", "\0", "\x0b", "ro", "console=",
        "dm=", " verity ", "ignore_corruption", "roothash=", "selinux=",
        "sysctl.kernel.sysrq=", "sysctl/", "0", "1",
    ];
    vec(proptest::sample::select(pieces), 0..60).prop_map(|parts| parts.concat().into_bytes())
}

proptest! {
    #[test]
    fn arbitrary_text(bytes in vec(any::<u8>(), 0..2_000)) {
        check(&audit_text(&bytes, &Context::new()));
    }

    #[test]
    fn command_like_text(bytes in fragments()) {
        let report = audit_text(&bytes, &Context::new());
        check(&report);
        prop_assert_eq!(report.variables(), Variables::from_text(&bytes).iter().count());
    }

    #[test]
    fn arbitrary_image(
        first in vec(any::<u8>(), 0..700),
        second in proptest::option::of(vec(any::<u8>(), 0..700)),
        size in proptest::option::of(0usize..700),
    ) {
        let mut layout = Layout::new();
        if let Some(size) = size {
            layout = layout.with_size(size);
        }
        if let Ok(image) = inspect_image(&first, second.as_deref(), &layout) {
            check(&audit_image(&image, &Context::new()));
        }
    }

    #[test]
    fn valid_block_with_arbitrary_content(content in fragments(), flag in any::<u8>()) {
        let size = 2_048;
        let data = raw_block(Some(flag), &content, size);
        let layout = redundant().with_size(size);
        let image = inspect_image(&data, None, &layout).unwrap();
        prop_assert_eq!(image.first().flag(), Some(flag));
        prop_assert!(image.first().variables().is_some());
        check(&audit_image(&image, &Context::new()));
    }
}
