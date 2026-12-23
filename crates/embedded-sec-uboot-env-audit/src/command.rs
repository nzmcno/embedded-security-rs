//! Names of U-Boot commands and what they mean for this audit.
//!
//! The names come from the command index of docs.u-boot.org and the list of command options. A
//! build can lack any of them and can add its own.

/// What a command does, as far as the audit cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Class {
    /// Runs the variables named in its arguments.
    Run,
    /// Runs `bootcmd`.
    RunBootcmd,
    /// Sets a variable.
    SetVariable,
    /// Removes variables.
    DeleteVariables,
    /// Computes the value of a variable.
    ComputeVariable,
    /// `env` with a sub-command.
    Env,
    SaveEnvironment,
    ImportEnvironment,
    /// Goes back to the compiled-in environment.
    DefaultEnvironment,
    /// Asks on the console for a value.
    AskUser,
    /// Sends or receives data over the network.
    Network,
    /// Receives data over the serial line.
    Serial,
    /// `usb`, harmless except for `usb read`.
    Usb,
    /// Loads from USB.
    UsbLoad,
    /// Loads a file; the first argument is the interface.
    FileLoad,
    /// Boots from an extlinux file; the first argument is the interface.
    Extlinux,
    /// `pxe`: configuration and images from the network.
    Pxe,
    /// Lets a connected computer or network peer read or write storage or memory.
    DeviceMode,
    /// Runs a script from memory.
    Script,
    /// `bootm`.
    BootImage,
    /// Starts something in a format without a signature.
    BootRaw,
    BootEfi,
    /// `bootflow`: standard boot.
    BootStandard,
    /// Shows a menu.
    Menu,
    /// Runs the command that follows it.
    Prefix,
    /// No finding.
    Other,
}

/// Result of looking up a command name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lookup {
    Known(&'static str, Class),
    /// An abbreviation that could stand for commands of different kinds.
    Ambiguous,
    Unknown,
}

const COMMANDS: &[(&str, Class)] = &[
    ("run", Class::Run),
    ("boot", Class::RunBootcmd),
    ("bootd", Class::RunBootcmd),
    ("setenv", Class::SetVariable),
    ("setexpr", Class::ComputeVariable),
    ("env", Class::Env),
    ("saveenv", Class::SaveEnvironment),
    ("askenv", Class::AskUser),
    ("editenv", Class::AskUser),
    ("tftpboot", Class::Network),
    ("tftp", Class::Network),
    ("tftpsrv", Class::Network),
    ("tftpput", Class::Network),
    ("dhcp", Class::Network),
    ("dhcp6", Class::Network),
    ("bootp", Class::Network),
    ("rarpboot", Class::Network),
    ("nfs", Class::Network),
    ("wget", Class::Network),
    ("pxe", Class::Pxe),
    ("loadb", Class::Serial),
    ("loads", Class::Serial),
    ("loadx", Class::Serial),
    ("loady", Class::Serial),
    ("usb", Class::Usb),
    ("usbboot", Class::UsbLoad),
    ("load", Class::FileLoad),
    ("fatload", Class::FileLoad),
    ("ext2load", Class::FileLoad),
    ("ext4load", Class::FileLoad),
    ("sqfsload", Class::FileLoad),
    ("erofsload", Class::FileLoad),
    ("zfsload", Class::FileLoad),
    ("btrload", Class::FileLoad),
    ("read", Class::FileLoad),
    ("sysboot", Class::Extlinux),
    ("ums", Class::DeviceMode),
    ("dfu", Class::DeviceMode),
    ("fastboot", Class::DeviceMode),
    ("rockusb", Class::DeviceMode),
    ("sdp", Class::DeviceMode),
    ("thordown", Class::DeviceMode),
    ("source", Class::Script),
    ("autoscr", Class::Script),
    ("bootm", Class::BootImage),
    ("bootz", Class::BootRaw),
    ("booti", Class::BootRaw),
    ("bootelf", Class::BootRaw),
    ("bootvx", Class::BootRaw),
    ("zboot", Class::BootRaw),
    ("go", Class::BootRaw),
    ("bootefi", Class::BootEfi),
    ("bootflow", Class::BootStandard),
    ("bootmenu", Class::Menu),
    ("eficonfig", Class::Menu),
    ("cedit", Class::Menu),
    ("time", Class::Prefix),
    // No finding from here on.
    ("abootimg", Class::Other),
    ("acpi", Class::Other),
    ("adtimg", Class::Other),
    ("avb", Class::Other),
    ("base", Class::Other),
    ("bcb", Class::Other),
    ("bdinfo", Class::Other),
    ("bind", Class::Other),
    ("blkcache", Class::Other),
    ("blkmap", Class::Other),
    ("bmp", Class::Other),
    ("bootcount", Class::Other),
    ("bootdev", Class::Other),
    ("bootmeth", Class::Other),
    ("bootstage", Class::Other),
    ("bootstd", Class::Other),
    ("button", Class::Other),
    ("cat", Class::Other),
    ("clk", Class::Other),
    ("cls", Class::Other),
    ("cmp", Class::Other),
    ("coninfo", Class::Other),
    ("cp", Class::Other),
    ("cpu", Class::Other),
    ("crc32", Class::Other),
    ("date", Class::Other),
    ("dcache", Class::Other),
    ("dm", Class::Other),
    ("dns", Class::Other),
    ("echo", Class::Other),
    ("efidebug", Class::Other),
    ("erase", Class::Other),
    ("exit", Class::Other),
    ("ext2ls", Class::Other),
    ("ext4ls", Class::Other),
    ("ext4size", Class::Other),
    ("extension", Class::Other),
    ("false", Class::Other),
    ("fatinfo", Class::Other),
    ("fatls", Class::Other),
    ("fatsize", Class::Other),
    ("fatwrite", Class::Other),
    ("fdt", Class::Other),
    ("fsinfo", Class::Other),
    ("fsload", Class::Other),
    ("fsls", Class::Other),
    ("fstype", Class::Other),
    ("fsuuid", Class::Other),
    ("fuse", Class::Other),
    ("gpio", Class::Other),
    ("gpt", Class::Other),
    ("hash", Class::Other),
    ("help", Class::Other),
    ("i2c", Class::Other),
    ("icache", Class::Other),
    ("ide", Class::Other),
    ("iminfo", Class::Other),
    ("imxtract", Class::Other),
    ("itest", Class::Other),
    ("led", Class::Other),
    ("loop", Class::Other),
    ("ls", Class::Other),
    ("lzmadec", Class::Other),
    ("mbr", Class::Other),
    ("md", Class::Other),
    ("md5sum", Class::Other),
    ("meminfo", Class::Other),
    ("mii", Class::Other),
    ("mm", Class::Other),
    ("mmc", Class::Other),
    ("mtd", Class::Other),
    ("mtdparts", Class::Other),
    ("mw", Class::Other),
    ("nand", Class::Other),
    ("nm", Class::Other),
    ("nvme", Class::Other),
    ("optee_rpmb", Class::Other),
    ("part", Class::Other),
    ("pci", Class::Other),
    ("ping", Class::Other),
    ("pinmux", Class::Other),
    ("pmic", Class::Other),
    ("poweroff", Class::Other),
    ("printenv", Class::Other),
    ("protect", Class::Other),
    ("pwm", Class::Other),
    ("regulator", Class::Other),
    ("reset", Class::Other),
    ("rng", Class::Other),
    ("sata", Class::Other),
    ("scsi", Class::Other),
    ("sf", Class::Other),
    ("sha1sum", Class::Other),
    ("showvar", Class::Other),
    ("size", Class::Other),
    ("sleep", Class::Other),
    ("sntp", Class::Other),
    ("sspi", Class::Other),
    ("temperature", Class::Other),
    ("test", Class::Other),
    ("[", Class::Other),
    ("timer", Class::Other),
    ("tpm", Class::Other),
    ("tpm2", Class::Other),
    ("true", Class::Other),
    ("ubi", Class::Other),
    ("ubifsload", Class::Other),
    ("ubifsls", Class::Other),
    ("ubifsmount", Class::Other),
    ("ubifsumount", Class::Other),
    ("ufs", Class::Other),
    ("unlz4", Class::Other),
    ("unzip", Class::Other),
    ("uuid", Class::Other),
    ("version", Class::Other),
    ("virtio", Class::Other),
    ("wdt", Class::Other),
    ("write", Class::Other),
];

const ENV_COMMANDS: &[(&str, Class)] = &[
    ("run", Class::Run),
    ("set", Class::SetVariable),
    ("save", Class::SaveEnvironment),
    ("import", Class::ImportEnvironment),
    // Another stored environment, which is not part of the input.
    ("load", Class::ImportEnvironment),
    ("ask", Class::AskUser),
    ("edit", Class::AskUser),
    ("callbacks", Class::Other),
    ("default", Class::DefaultEnvironment),
    ("delete", Class::DeleteVariables),
    ("erase", Class::Other),
    ("exists", Class::Other),
    ("export", Class::Other),
    ("flags", Class::Other),
    ("grep", Class::Other),
    ("info", Class::Other),
    ("print", Class::Other),
    ("select", Class::Other),
];

/// Look up a command. A suffix such as `.b` is ignored, abbreviations are accepted.
pub(crate) fn lookup(name: &[u8]) -> Lookup {
    let base = name.split(|&byte| byte == b'.').next().unwrap_or(name);
    lookup_in(COMMANDS, base)
}

/// Look up a sub-command of `env`.
pub(crate) fn lookup_env(name: &[u8]) -> Lookup {
    lookup_in(ENV_COMMANDS, name)
}

fn lookup_in(table: &[(&'static str, Class)], name: &[u8]) -> Lookup {
    if name.is_empty() {
        return Lookup::Unknown;
    }
    if let Some(&(known, class)) = table.iter().find(|(known, _)| known.as_bytes() == name) {
        return Lookup::Known(known, class);
    }
    let mut matches = table
        .iter()
        .filter(|(known, _)| known.as_bytes().starts_with(name));
    let Some(&(known, class)) = matches.next() else {
        return Lookup::Unknown;
    };
    if matches.all(|&(_, other)| other == class) {
        Lookup::Known(known, class)
    } else {
        Lookup::Ambiguous
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_names_win_over_longer_ones() {
        assert_eq!(lookup(b"boot"), Lookup::Known("boot", Class::RunBootcmd));
        assert_eq!(lookup(b"bootm"), Lookup::Known("bootm", Class::BootImage));
        assert_eq!(lookup(b"usb"), Lookup::Known("usb", Class::Usb));
        assert_eq!(lookup(b"cp.b"), Lookup::Known("cp", Class::Other));
    }

    #[test]
    fn abbreviations() {
        assert_eq!(lookup(b"dhc"), Lookup::Known("dhcp", Class::Network));
        assert_eq!(lookup(b"fatl"), Lookup::Ambiguous);
        assert_eq!(lookup(b"tftpb"), Lookup::Known("tftpboot", Class::Network));
        assert_eq!(lookup(b"sour"), Lookup::Known("source", Class::Script));
        assert_eq!(lookup(b"b"), Lookup::Ambiguous);
        assert_eq!(lookup_env(b"imp"), Lookup::Known("import", Class::ImportEnvironment));
        assert_eq!(lookup_env(b"e"), Lookup::Ambiguous);
    }

    #[test]
    fn unknown_names() {
        assert_eq!(lookup(b""), Lookup::Unknown);
        assert_eq!(lookup(b".b"), Lookup::Unknown);
        assert_eq!(lookup(b"vendor_check"), Lookup::Unknown);
        assert_eq!(lookup(b"TFTPBOOT"), Lookup::Unknown);
    }

    #[test]
    fn names_are_unique() {
        for table in [COMMANDS, ENV_COMMANDS] {
            for (index, (name, _)) in table.iter().enumerate() {
                assert!(table.iter().skip(index + 1).all(|(other, _)| other != name));
            }
        }
    }
}
