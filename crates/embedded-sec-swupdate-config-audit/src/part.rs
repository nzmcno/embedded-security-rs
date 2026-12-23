//! What the handlers of SWUpdate do, and patterns for hardware revisions.

use crate::finding::Severity;
use crate::text::Text;

/// What matters here about a handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// Writes what is in the image, or checks something.
    Plain,
    Lua,
    Shell,
    /// Switches between two copies.
    Switch,
    /// Sets boot loader variables from a file.
    Environment,
    /// Streams the part into a program.
    Executor,
    /// Hands the part to another process.
    Remote,
    /// Sends the part to another device.
    Forward,
    Delta,
    /// Copies from one place of the device to another.
    Copy,
    /// Changes partitions, volumes or file systems.
    Layout,
}

/// Name, role, and whether it works without a file from the image.
const HANDLERS: [(&str, Role, bool); 44] = [
    ("archive", Role::Plain, false),
    ("tar", Role::Plain, false),
    ("raw", Role::Plain, false),
    ("rawfile", Role::Plain, false),
    ("flash", Role::Plain, false),
    ("flash-hamming1", Role::Plain, false),
    ("ubivol", Role::Plain, false),
    // Writes into a partition, and leaves the partitions as they are.
    ("gptpart", Role::Plain, false),
    ("rdiff_image", Role::Plain, false),
    ("rdiff_file", Role::Plain, false),
    ("btrfs-receive", Role::Plain, false),
    ("dummy", Role::Plain, false),
    ("docker_imageload", Role::Plain, false),
    ("docker_containercreate", Role::Plain, false),
    ("docker_imagedelete", Role::Plain, true),
    ("docker_imageprune", Role::Plain, true),
    ("docker_containerdelete", Role::Plain, true),
    ("docker_containerstart", Role::Plain, true),
    ("docker_containerstop", Role::Plain, true),
    ("readback", Role::Plain, true),
    ("uniqueuuid", Role::Plain, true),
    ("lua", Role::Lua, false),
    ("shellscript", Role::Shell, false),
    ("preinstall", Role::Shell, false),
    ("postinstall", Role::Shell, false),
    ("ubiswap", Role::Switch, true),
    ("gptswap", Role::Switch, true),
    ("ssblswitch", Role::Switch, true),
    ("toggleboot", Role::Switch, true),
    ("emmc_boot", Role::Switch, true),
    ("emmc_boot_toggle", Role::Switch, true),
    ("bootloader", Role::Environment, false),
    ("executor", Role::Executor, false),
    ("remote", Role::Remote, false),
    ("swuforward", Role::Forward, false),
    ("mcumgr", Role::Forward, false),
    ("ucfw", Role::Forward, false),
    ("delta", Role::Delta, false),
    ("copy", Role::Copy, true),
    ("rawcopy", Role::Copy, true),
    ("ubipartition", Role::Layout, true),
    ("diskpart", Role::Layout, true),
    ("diskformat", Role::Layout, true),
    ("btrfs", Role::Layout, true),
];

/// The role of a handler, and whether it works without a file. `None` if this crate
/// does not know it.
pub(crate) fn handler(name: Text<'_>) -> Option<(Role, bool)> {
    HANDLERS
        .iter()
        .find(|(known, _, _)| name.is(known))
        .map(|(_, role, works_without_file)| (*role, *works_without_file))
}

/// Judges an entry of `hardware-compatibility`. `None` if it is no pattern, or one
/// that covers whole names and has no part for anything.
pub(crate) fn weak_pattern(entry: Text<'_>) -> Option<Severity> {
    const PREFIX: &str = "#RE:";
    if !entry.starts_with(PREFIX) {
        return None;
    }
    let mut starts_right = None;
    let mut ends_right = false;
    let mut has_choice = false;
    let mut accepts_anything = false;
    let mut depth = 0usize;
    let mut is_escaped = false;
    let mut previous = None;
    for byte in entry.bytes().skip(PREFIX.len()) {
        starts_right = starts_right.or(Some(byte == b'^'));
        ends_right = byte == b'$' && !is_escaped;
        if is_escaped {
            is_escaped = false;
            previous = None;
            continue;
        }
        match byte {
            b'\\' => is_escaped = true,
            b'(' => depth = depth.saturating_add(1),
            b')' => depth = depth.saturating_sub(1),
            // `^1|2$` means "starts with 1, or ends with 2".
            b'|' if depth == 0 => has_choice = true,
            b'*' | b'+' if previous == Some(b'.') => accepts_anything = true,
            _ => {}
        }
        previous = Some(byte);
    }
    if accepts_anything || starts_right.is_none() {
        Some(Severity::Medium)
    } else if starts_right == Some(true) && ends_right && !has_choice {
        None
    } else {
        Some(Severity::Low)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::Style;

    fn text(raw: &str) -> Text<'_> {
        Text::new(raw.as_bytes(), Style::Bare)
    }

    #[test]
    fn handlers() {
        assert_eq!(handler(text("raw")), Some((Role::Plain, false)));
        assert_eq!(handler(text("ubiswap")), Some((Role::Switch, true)));
        assert_eq!(handler(text("gptpart")), Some((Role::Plain, false)));
        assert_eq!(handler(text("diskpart")), Some((Role::Layout, true)));
        assert_eq!(handler(text("Raw")), None);
        assert_eq!(handler(text("")), None);
        for (index, (name, _, _)) in HANDLERS.iter().enumerate() {
            let first = HANDLERS.iter().position(|(other, _, _)| other == name);
            assert_eq!(first, Some(index), "{name}");
        }
    }

    #[test]
    fn patterns() {
        for (entry, expected) in [
            ("1.0", None),
            (".*", None),
            ("#RE:^1[.][023]$", None),
            (r"#RE:^1\.(0|2)$", None),
            ("#RE:1.0", Some(Severity::Low)),
            ("#RE:^1.0", Some(Severity::Low)),
            ("#RE:1.0$", Some(Severity::Low)),
            (r"#RE:^1.0\$", Some(Severity::Low)),
            ("#RE:^1|2$", Some(Severity::Low)),
            ("#RE:^.*$", Some(Severity::Medium)),
            ("#RE:^1.+$", Some(Severity::Medium)),
            (r"#RE:^1\.*$", None),
            ("#RE:", Some(Severity::Medium)),
        ] {
            assert_eq!(weak_pattern(text(entry)), expected, "{entry}");
        }
    }
}
