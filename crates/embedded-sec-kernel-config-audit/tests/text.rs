//! Heading, kind of the text, contradictions, unusual lines and limits.

mod common;

use common::{changed, found_in, hardened, kinds, state, visited, with, END, HEADING};
use embedded_sec_kernel_config_audit::{
    audit_config, visit_options, Architecture, Context, FileKind, FindingKind, IncompleteReason,
    KernelVersion, OptionState, Severity, MAX_FILE_LEN,
};

fn reason(text: &str, context: &Context) -> Option<IncompleteReason> {
    kinds(text, context).into_iter().find_map(|kind| match kind {
        FindingKind::NotComplete(reason) => Some(reason),
        _ => None,
    })
}

#[test]
fn complete_or_not() {
    let none = Context::new();
    let complete = none.with_file_kind(FileKind::Complete);
    let whole = hardened();
    assert_eq!(reason(&whole, &none), None);
    assert_eq!(
        reason(&whole, &none.with_file_kind(FileKind::Fragment)),
        Some(IncompleteReason::Stated)
    );

    let body = whole.replace(HEADING, "");
    assert_eq!(reason(&body, &none), Some(IncompleteReason::NoHeading));
    let known = complete.with_version(KernelVersion::new(6, 12));
    assert_eq!(found_in(&body, &known), ["info CMDLINE CMDLINE"]);

    let cut = whole.replace(END, "");
    assert_eq!(reason(&cut, &none), Some(IncompleteReason::EndMissing));
    assert_eq!(reason(&cut, &complete), Some(IncompleteReason::EndMissing));

    let bare: String = whole
        .lines()
        .filter(|line| !line.starts_with("# CONFIG_"))
        .map(|line| format!("{line}\n"))
        .collect();
    assert_eq!(reason(&bare, &none), Some(IncompleteReason::CommentsRemoved));

    // The build writes these in every configuration.
    for name in ["ARM64", "MODULES", "NET", "DEBUG_KERNEL"] {
        assert_eq!(
            reason(&with(&[(name, "")]), &complete),
            Some(IncompleteReason::OptionsMissing),
            "{name}"
        );
    }
}

#[test]
fn end_of_an_old_file() {
    let heading = HEADING.replace("6.12.0", "4.9.0");
    let menus = "CONFIG_ARM64=y\nCONFIG_MODULES=y\n# CONFIG_NET is not set\n\
        # Kernel hacking\nCONFIG_DEBUG_KERNEL=y\n# Security options\n";
    let text = format!("{heading}{menus}# Library routines\n");
    assert_eq!(reason(&text, &Context::new()), None);
    let text = format!("{heading}{menus}");
    assert_eq!(
        reason(&text, &Context::new()),
        Some(IncompleteReason::EndMissing)
    );
}

#[test]
fn other_projects_are_refused() {
    for title in [
        "U-Boot 2026.10 Configuration",
        "Busybox version: 1.36.1",
        "Espressif IoT Development Framework (ESP-IDF) 5.3.0 Project Configuration",
    ] {
        let text = hardened().replace("Linux/arm64 6.12.0 Kernel Configuration", title);
        let context = Context::new().with_file_kind(FileKind::Complete);
        assert_eq!(found_in(&text, &context), ["high OTHER-PROJECT -"]);
        let report = audit_config::<4>(text.as_bytes(), &context);
        assert!(report.is_incomplete());
        assert_eq!(report.facts().file_kind, None);
        let mut count = 0;
        visit_options(text.as_bytes(), &context, |_| count += 1);
        assert_eq!(count, 0);
    }
}

#[test]
fn unknown_facts() {
    let found = found_in("", &Context::new());
    assert_eq!(
        found.get(..3),
        Some(
            &[
                "low VERSION -".to_owned(),
                "low ARCH -".to_owned(),
                "medium NOT-COMPLETE -".to_owned(),
            ][..]
        )
    );
    let text = hardened().replace("Linux/arm64", "Linux/powerpc");
    let text = text.replace("CONFIG_ARM64=y\n", "");
    assert!(kinds(&text, &Context::new()).contains(&FindingKind::ArchitectureNotCovered));
}

#[test]
fn contradictions() {
    let none = Context::new();
    let version = none.with_version(KernelVersion::new(5, 10));
    let report = audit_config::<64>(hardened().as_bytes(), &version);
    assert_eq!(report.facts().version, None);
    assert!(kinds(&hardened(), &version).contains(&FindingKind::VersionConflict));

    let architecture = none.with_architecture(Architecture::Arm);
    let report = audit_config::<64>(hardened().as_bytes(), &architecture);
    assert_eq!(report.facts().architecture, None);
    assert!(kinds(&hardened(), &architecture).contains(&FindingKind::ArchitectureConflict));

    let text = with(&[("X86", "CONFIG_X86=y")]);
    assert!(kinds(&text, &none).contains(&FindingKind::ArchitectureConflict));

    let twice = format!("{}{}", HEADING.replace("6.12", "6.1"), hardened());
    let found = kinds(&twice, &none);
    assert!(found.contains(&FindingKind::VersionConflict));
    assert!(!found.contains(&FindingKind::ArchitectureConflict));
}

#[test]
fn duplicates() {
    let same = "CONFIG_FORTIFY_SOURCE=y\nCONFIG_FORTIFY_SOURCE=y";
    assert_eq!(
        changed(&[("FORTIFY_SOURCE", same)]),
        ["low DUPLICATE FORTIFY_SOURCE"]
    );
    let off = "CONFIG_FORTIFY_SOURCE=y\n# CONFIG_FORTIFY_SOURCE is not set";
    assert_eq!(
        changed(&[("FORTIFY_SOURCE", off)]),
        ["medium DUPLICATE FORTIFY_SOURCE", "medium OFF FORTIFY_SOURCE"]
    );
    let on = "# CONFIG_FORTIFY_SOURCE is not set\nCONFIG_FORTIFY_SOURCE=y";
    assert_eq!(
        changed(&[("FORTIFY_SOURCE", on)]),
        ["medium DUPLICATE FORTIFY_SOURCE"]
    );
}

#[test]
fn values_without_effect() {
    for line in [
        "CONFIG_FORTIFY_SOURCE=Y",
        "CONFIG_FORTIFY_SOURCE=",
        "CONFIG_FORTIFY_SOURCE=m",
        "# CONFIG_FORTIFY_SOURCE is not set # why",
    ] {
        assert_eq!(
            changed(&[("FORTIFY_SOURCE", line)]),
            ["medium VALUE FORTIFY_SOURCE"],
            "{line}"
        );
    }
    let kept = "CONFIG_FORTIFY_SOURCE=y\nCONFIG_FORTIFY_SOURCE=0";
    let text = with(&[("FORTIFY_SOURCE", kept)]);
    let (value, _) = state("FORTIFY_SOURCE", &text, &Context::new());
    assert_eq!(value, OptionState::BuiltIn);
}

#[test]
fn lines_that_are_ignored() {
    let text = format!(" CONFIG_DEVMEM=y\n{}", hardened());
    let found = visited(&text, &Context::new());
    let first = found.first().expect("one finding");
    assert_eq!(first.kind, FindingKind::UnexpectedLines { count: 1 });
    assert_eq!(first.line, Some(1));
    assert_eq!(found.len(), 2);

    // Not an assignment, only a comment.
    let text = format!("#CONFIG_KEXEC=y\n{}", hardened());
    assert_eq!(found_in(&text, &Context::new()), ["info CMDLINE CMDLINE"]);

    let text = with(&[("KPROBES", "# CONFIG_KPROBES is not set\0 or is it")]);
    assert_eq!(
        found_in(&text, &Context::new()),
        ["low NUL -", "info CMDLINE CMDLINE"]
    );
}

#[test]
fn carriage_returns() {
    let text = hardened().replace('\n', "\r\n");
    assert_eq!(found_in(&text, &Context::new()), ["info CMDLINE CMDLINE"]);
}

#[test]
fn size_limit() {
    let mut text = "\n".repeat(MAX_FILE_LEN);
    assert!(!kinds(&text, &Context::new()).contains(&FindingKind::TooLarge));
    text.push('\n');
    assert_eq!(found_in(&text, &Context::new()), ["high TOO-LARGE -"]);
}

#[test]
fn full_report_keeps_severe_findings() {
    let text = with(&[
        ("KPROBES", "CONFIG_KPROBES=y"),
        ("KEXEC", "CONFIG_KEXEC=y"),
        ("VMAP_STACK", "# CONFIG_VMAP_STACK is not set"),
    ]);
    let report = audit_config::<1>(text.as_bytes(), &Context::new());
    assert_eq!((report.len(), report.dropped()), (1, 3));
    assert!(report
        .iter()
        .all(|finding| finding.severity == Severity::High));
}
