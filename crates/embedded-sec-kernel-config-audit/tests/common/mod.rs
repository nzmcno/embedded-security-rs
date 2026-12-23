//! Synthetic configurations, and short forms of their findings.

// Every test file uses only some of these.
#![allow(dead_code)]

use embedded_sec_kernel_config_audit::{
    visit_findings, visit_options, Context, Finding, FindingKind, OptionState,
};

/// Heading of [`HARDENED`].
pub const HEADING: &str = "#\n\
    # Automatically generated file; DO NOT EDIT.\n\
    # Linux/arm64 6.12.0 Kernel Configuration\n\
    #\n";

pub const END: &str = "# end of Kernel hacking\n";

/// Lines of a file for which the only finding is the note about its command line.
const OPTIONS: &str = "\
CONFIG_ARM64=y
CONFIG_MMU=y
CONFIG_NET=y
CONFIG_PROC_FS=y
CONFIG_SECCOMP=y
CONFIG_SECCOMP_FILTER=y
CONFIG_STACKPROTECTOR=y
CONFIG_STACKPROTECTOR_STRONG=y
CONFIG_STRICT_KERNEL_RWX=y
CONFIG_VMAP_STACK=y
CONFIG_RANDOMIZE_BASE=y
CONFIG_UNMAP_KERNEL_AT_EL0=y
CONFIG_ARM64_SW_TTBR0_PAN=y
CONFIG_CMDLINE=\"console=null\"
CONFIG_CMDLINE_FORCE=y
CONFIG_MODULES=y
CONFIG_STRICT_MODULE_RWX=y
CONFIG_MODULE_SIG=y
CONFIG_MODULE_SIG_FORCE=y
CONFIG_MODULE_SIG_HASH=\"sha512\"
# CONFIG_MODULE_FORCE_LOAD is not set
CONFIG_DEFAULT_MMAP_MIN_ADDR=32768
# CONFIG_COMPAT_BRK is not set
CONFIG_SLAB_FREELIST_RANDOM=y
CONFIG_SLAB_FREELIST_HARDENED=y
# CONFIG_KEXEC is not set
# CONFIG_KEXEC_FILE is not set
# CONFIG_HIBERNATION is not set
CONFIG_BPF_SYSCALL=y
CONFIG_BPF_UNPRIV_DEFAULT_OFF=y
# CONFIG_LEGACY_TIOCSTI is not set
# CONFIG_LDISC_AUTOLOAD is not set
# CONFIG_DEVMEM is not set
# CONFIG_DEVPORT is not set
# CONFIG_PROC_KCORE is not set
CONFIG_SECURITY=y
CONFIG_SECURITY_YAMA=y
CONFIG_SECURITY_DMESG_RESTRICT=y
# CONFIG_SECURITY_SELINUX is not set
CONFIG_HARDENED_USERCOPY=y
CONFIG_FORTIFY_SOURCE=y
CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y
CONFIG_DEBUG_KERNEL=y
# CONFIG_KGDB is not set
# CONFIG_DEBUG_FS is not set
# CONFIG_MAGIC_SYSRQ is not set
# CONFIG_KPROBES is not set
";

/// The note that every text with a command line gets.
const NOTE: &str = "info CMDLINE CMDLINE";

pub fn hardened() -> String {
    format!("{HEADING}{OPTIONS}{END}")
}

pub fn not_set(name: &str) -> String {
    format!("# CONFIG_{name} is not set")
}

/// [`hardened`] with some options changed. Each change is a name and its new line. An empty line
/// removes the option. Options that the text does not have are added.
pub fn with(changes: &[(&str, &str)]) -> String {
    let mut lines: Vec<String> = OPTIONS.lines().map(str::to_owned).collect();
    for (name, new) in changes {
        let set = format!("CONFIG_{name}=");
        let unset = not_set(name);
        match lines
            .iter()
            .position(|line| line.starts_with(&set) || *line == unset)
        {
            Some(at) => lines[at] = (*new).to_owned(),
            None => lines.push((*new).to_owned()),
        }
    }
    format!("{HEADING}{}\n{END}", lines.join("\n"))
}

/// All findings, in the order of the visitor.
pub fn visited(text: &str, context: &Context) -> Vec<Finding> {
    let mut all = Vec::new();
    visit_findings(text.as_bytes(), context, |finding| all.push(finding));
    all
}

/// Severity, code without `KCA-`, and option or `-`.
fn show(finding: &Finding) -> String {
    let code = finding.kind.code();
    let code = code.strip_prefix("KCA-").unwrap_or(code);
    format!("{} {code} {}", finding.severity, finding.option.unwrap_or("-"))
}

pub fn found_in(text: &str, context: &Context) -> Vec<String> {
    visited(text, context).iter().map(show).collect()
}

/// Findings of [`with`], without the note about the command line.
pub fn changed(changes: &[(&str, &str)]) -> Vec<String> {
    let mut all = found_in(&with(changes), &Context::new());
    all.retain(|finding| finding != NOTE);
    all
}

/// Findings about options whose name contains `part`.
pub fn about(part: &str, text: &str, context: &Context) -> Vec<String> {
    visited(text, context)
        .iter()
        .filter(|finding| finding.option.is_some_and(|name| name.contains(part)))
        .map(show)
        .collect()
}

pub fn kinds(text: &str, context: &Context) -> Vec<FindingKind> {
    visited(text, context)
        .iter()
        .map(|finding| finding.kind)
        .collect()
}

/// State and line of an option.
pub fn state(name: &str, text: &str, context: &Context) -> (OptionState, Option<u32>) {
    let mut found = None;
    visit_options(text.as_bytes(), context, |option| {
        if option.name == name {
            found = Some((option.state, option.line));
        }
    });
    found.expect("the crate knows this option")
}
