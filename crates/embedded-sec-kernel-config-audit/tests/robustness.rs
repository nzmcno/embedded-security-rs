//! No text of the file in any output, and no panic on any input.

mod common;

use common::hardened;
use embedded_sec_kernel_config_audit::{
    audit_config, visit_findings, visit_options, Context, DeviceStage, Finding, Severity,
};
use proptest::prelude::*;

/// Occurs in no message of the crate.
const SECRET: &str = "zqz";

fn all_findings(text: &[u8], context: &Context) -> Vec<Finding> {
    let mut all = Vec::new();
    visit_findings(text, context, |finding| all.push(finding));
    all
}

#[test]
fn no_text_of_the_file_is_printed() {
    let text = hardened().replace("console=null", "console=ttyS0 wifi.psk=a root=/dev/sda1 rw");
    let context = Context::new();
    for at in 0..=text.len() {
        let (before, after) = text.split_at(at);
        let changed = format!("{before}{SECRET}{after}");
        let report = audit_config::<128>(changed.as_bytes(), &context);
        assert!(!format!("{report:?}").contains(SECRET));
        for finding in report.iter() {
            assert!(!finding.to_string().contains(SECRET));
        }
        visit_options(changed.as_bytes(), &context, |option| {
            assert!(!format!("{option:?}").contains(SECRET));
        });
    }
}

fn check_invariants(text: &[u8]) -> Result<(), TestCaseError> {
    let context = Context::new();
    let all = all_findings(text, &context);
    let lines = text.split(|&byte| byte == b'\n').count();
    for finding in &all {
        if let Some(line) = finding.line {
            prop_assert!(line >= 1 && line as usize <= lines);
        }
        prop_assert!(finding.to_string().contains("KCA-"));
    }

    let report = audit_config::<4>(text, &context);
    prop_assert_eq!(report.len() + report.dropped(), all.len());
    prop_assert_eq!(
        report.highest_severity(),
        all.iter().map(|finding| finding.severity).max()
    );
    prop_assert_eq!(
        report.is_incomplete(),
        all.iter().any(|finding| finding.kind.is_unknown())
    );
    // Whatever is dropped is not more severe than what is stored.
    let least = report.iter().map(|finding| finding.severity).min();
    for severity in [Severity::High, Severity::Medium, Severity::Low] {
        let stored = report
            .iter()
            .filter(|finding| finding.severity == severity)
            .count();
        prop_assert!(stored == report.count(severity) || least >= Some(severity));
    }

    // The stage changes severities, but not what is found.
    let development = context.with_stage(DeviceStage::Development);
    let lowered = all_findings(text, &development);
    prop_assert_eq!(lowered.len(), all.len());
    for (one, other) in all.iter().zip(&lowered) {
        prop_assert_eq!(one.kind, other.kind);
        prop_assert!(other.severity <= one.severity);
    }
    Ok(())
}

/// Lines that the audit knows, with all kinds of values.
fn any_line() -> impl Strategy<Value = String> {
    let name = prop::sample::select(vec![
        "ARM64",
        "X86",
        "MMU",
        "MODULES",
        "MODULE_SIG",
        "MODULE_SIG_HASH",
        "DEBUG_RODATA",
        "STRICT_KERNEL_RWX",
        "STACKPROTECTOR",
        "CC_STACKPROTECTOR_NONE",
        "DEVMEM",
        "STRICT_DEVMEM",
        "KEXEC_FILE",
        "KEXEC_SIG_FORCE",
        "MAGIC_SYSRQ",
        "MAGIC_SYSRQ_DEFAULT_ENABLE",
        "DEFAULT_MMAP_MIN_ADDR",
        "CMDLINE",
        "CMDLINE_FORCE",
        "OTHER",
    ]);
    let value = prop::sample::select(vec![
        "=y",
        "=n",
        "=m",
        "=",
        "=0x1",
        "=4096",
        "=\"sha1\"",
        "=\"rw root=/dev/sda1 -- s\"",
        "=\"open",
        "",
    ]);
    (name, value, any::<bool>()).prop_map(|(name, value, is_off)| {
        if is_off {
            format!("# CONFIG_{name} is not set\n")
        } else {
            format!("CONFIG_{name}{value}\n")
        }
    })
}

proptest! {
    #[test]
    fn any_bytes(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        check_invariants(&bytes)?;
    }

    #[test]
    fn any_configuration(lines in prop::collection::vec(any_line(), 0..40)) {
        check_invariants(lines.concat().as_bytes())?;
    }

    #[test]
    fn any_command_line(words in "[ -~]{0,300}") {
        check_invariants(format!("CONFIG_CMDLINE=\"{words}\"\n").as_bytes())?;
    }

    #[test]
    fn a_weak_line_at_the_end_is_always_found(
        lines in prop::collection::vec(any_line(), 0..40),
    ) {
        let text = format!("{}CONFIG_KEXEC=y\n", lines.concat());
        let found = all_findings(text.as_bytes(), &Context::new());
        prop_assert!(found
            .iter()
            .any(|finding| finding.severity == Severity::High && finding.option == Some("KEXEC")));
    }
}
