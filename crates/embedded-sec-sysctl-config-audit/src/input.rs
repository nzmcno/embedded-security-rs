//! What the caller supplies, and which files a tool reads in which order.

use core::fmt;

/// Largest number of files that is evaluated.
pub const MAX_FILES: usize = 32;

/// Largest number of bytes that is evaluated, all files together.
pub const MAX_TOTAL_LEN: usize = 65_536;

/// Largest number of lines, all files together, that name a setting of the table.
pub const MAX_ASSIGNMENTS: usize = 256;

/// The program that applies the files when the device starts.
///
/// It decides which files are read, in which order, and what a line means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Tool {
    /// `sysctl -p` of procps with the files in the order in which you supply them.
    ProcpsLoad,
    /// `sysctl --system` of procps. The order follows from place and name of the files.
    ProcpsSystem,
    /// `sysctl -p` of BusyBox with the files in the order in which you supply them. The format of
    /// the files is not documented, which gives additional findings.
    BusyBoxLoad,
    /// `systemd-sysctl` without arguments, as in `systemd-sysctl.service`. The order follows from
    /// place and name of the files. It does not read `/etc/sysctl.conf`.
    SystemdSysctl,
    /// Not known. An order that matters is then a finding.
    Unknown,
}

impl Tool {
    /// Whether it reads `sysctl.d` directories by itself.
    const fn reads_directories(self) -> bool {
        matches!(self, Self::ProcpsSystem | Self::SystemdSysctl)
    }

    pub(crate) const fn is_procps(self) -> bool {
        matches!(self, Self::ProcpsLoad | Self::ProcpsSystem)
    }

    /// Whether the format of the files is documented, and that the last line for a setting counts.
    pub(crate) const fn is_documented(self) -> bool {
        self.is_procps() || matches!(self, Self::SystemdSysctl)
    }
}

/// What the device is. The files do not say so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceRole {
    /// It forwards packets between networks on purpose.
    Router,
    /// It does not.
    Host,
    /// Not known. Every setting is judged as for the role for which it is worse.
    Unknown,
}

/// Where a file is on the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Place {
    /// `/etc/sysctl.d`
    Etc,
    /// `/run/sysctl.d`
    Run,
    /// `/usr/local/lib/sysctl.d`
    UsrLocalLib,
    /// `/usr/lib/sysctl.d`. Use this also if `/lib` is a link to `/usr/lib`.
    UsrLib,
    /// `/lib/sysctl.d`, if it is a directory of its own.
    Lib,
    /// The file `/etc/sysctl.conf`.
    SysctlConf,
    /// Anywhere else. Only tools that load named files read it.
    Other,
}

/// One file of the image.
///
/// Neither name nor content ever appear in a finding. `Debug` prints lengths.
#[derive(Clone, Copy)]
pub struct ConfigFile<'a> {
    place: Place,
    name: &'a [u8],
    pub(crate) content: &'a [u8],
}

impl<'a> ConfigFile<'a> {
    /// A file of a `sysctl.d` directory. `name` is the file name without the directory, such as
    /// `99-gateway.conf`.
    ///
    /// Supply a link to `/dev/null` as a file without content: it replaces files of the same name
    /// in lower directories.
    #[must_use]
    pub const fn new(place: Place, name: &'a [u8], content: &'a [u8]) -> Self {
        Self {
            place,
            name,
            content,
        }
    }

    /// The file `/etc/sysctl.conf`.
    #[must_use]
    pub const fn sysctl_conf(content: &'a [u8]) -> Self {
        Self::new(Place::SysctlConf, b"sysctl.conf", content)
    }

    /// A file whose name and place do not matter, for tools that load named files.
    #[must_use]
    pub const fn plain(content: &'a [u8]) -> Self {
        Self::new(Place::Other, b"", content)
    }
}

impl fmt::Debug for ConfigFile<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ConfigFile {{ place: {:?}, name: <{} bytes>, content: <{} bytes> }}",
            self.place,
            self.name.len(),
            self.content.len()
        )
    }
}

/// What a tool does with a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    Read,
    /// A file of the same name in a higher directory replaces it.
    Replaced,
    NotRead,
}

/// Returns what `tool` does with a file of the list.
pub(crate) fn status(tool: Tool, files: &[ConfigFile<'_>], file: &ConfigFile<'_>) -> Status {
    if !tool.reads_directories() {
        return Status::Read;
    }
    if file.place == Place::SysctlConf && tool == Tool::ProcpsSystem {
        return Status::Read;
    }
    if !is_in_directory(tool, file) {
        return Status::NotRead;
    }
    let is_replaced = files.iter().any(|other| {
        is_in_directory(tool, other) && other.name == file.name && other.place < file.place
    });
    if is_replaced {
        Status::Replaced
    } else {
        Status::Read
    }
}

/// Whether the tool finds the file in one of its directories.
fn is_in_directory(tool: Tool, file: &ConfigFile<'_>) -> bool {
    let is_listed = match file.place {
        Place::Etc | Place::Run | Place::UsrLocalLib | Place::UsrLib => true,
        Place::Lib => tool == Tool::ProcpsSystem,
        Place::SysctlConf | Place::Other => false,
    };
    is_listed && file.name.ends_with(b".conf")
}

/// Indexes of files in the order in which a tool reads them. Files that it does not read are
/// included; see [`status`].
pub(crate) struct Order {
    indexes: [u8; MAX_FILES],
    len: usize,
}

impl Order {
    /// `files` has at most [`MAX_FILES`] entries. Further ones are left out.
    pub(crate) fn new(tool: Tool, files: &[ConfigFile<'_>]) -> Self {
        let mut order = Self {
            indexes: [0; MAX_FILES],
            len: 0,
        };
        for (slot, index) in order.indexes.iter_mut().zip(0u8..).take(files.len()) {
            *slot = index;
            order.len += 1;
        }
        if tool.reads_directories() {
            if let Some(used) = order.indexes.get_mut(..order.len) {
                // The index as the last key keeps the order of the caller for equal names.
                used.sort_unstable_by_key(|&index| {
                    let file = files.get(usize::from(index));
                    (
                        file.map(|file| file.place == Place::SysctlConf),
                        file.map(|file| file.name),
                        index,
                    )
                });
            }
        }
        order
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = u8> + '_ {
        self.indexes.iter().copied().take(self.len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::vec::Vec;

    fn file(place: Place, name: &'static str) -> ConfigFile<'static> {
        ConfigFile::new(place, name.as_bytes(), b"")
    }

    fn order(tool: Tool, files: &[ConfigFile<'_>]) -> Vec<u8> {
        let order = Order::new(tool, files);
        let read = order
            .iter()
            .filter(|&index| status(tool, files, &files[usize::from(index)]) == Status::Read);
        read.collect()
    }

    #[test]
    fn debug_prints_only_lengths() {
        let file = ConfigFile::new(Place::Etc, b"secret.conf", b"secret");
        assert_eq!(
            format!("{file:?}"),
            "ConfigFile { place: Etc, name: <11 bytes>, content: <6 bytes> }"
        );
    }

    #[test]
    fn files_and_order() {
        let files = [
            ConfigFile::sysctl_conf(b""),
            file(Place::UsrLib, "50-b.conf"),
            file(Place::Etc, "90-c.conf"),
            file(Place::Etc, "50-b.conf"),
            file(Place::Lib, "10-a.conf"),
            file(Place::Etc, "README"),
            file(Place::Other, "20-x.conf"),
        ];
        assert_eq!(order(Tool::ProcpsSystem, &files), [4, 3, 2, 0]);
        assert_eq!(order(Tool::SystemdSysctl, &files), [3, 2]);
        for tool in [Tool::ProcpsLoad, Tool::BusyBoxLoad, Tool::Unknown] {
            assert_eq!(order(tool, &files), [0, 1, 2, 3, 4, 5, 6]);
        }
        let state = |index: usize| status(Tool::SystemdSysctl, &files, &files[index]);
        assert_eq!(state(0), Status::NotRead);
        assert_eq!(state(1), Status::Replaced);
        assert_eq!(state(4), Status::NotRead);
        assert_eq!(state(5), Status::NotRead);
        assert_eq!(state(6), Status::NotRead);
    }

    #[test]
    fn the_name_decides_before_the_directory() {
        let files = [
            file(Place::Etc, "10-a.conf"),
            file(Place::UsrLib, "90-z.conf"),
            file(Place::Run, "5.conf"),
        ];
        // Byte by byte: "10" is before "5".
        assert_eq!(order(Tool::SystemdSysctl, &files), [0, 2, 1]);
    }

    #[test]
    fn a_file_that_is_not_read_replaces_nothing() {
        let files = [
            file(Place::Other, "a.conf"),
            file(Place::Etc, "a.conf"),
            file(Place::Etc, "a.conf"),
        ];
        assert_eq!(order(Tool::SystemdSysctl, &files), [1, 2]);
    }

    #[test]
    fn number_of_files() {
        let files = [ConfigFile::plain(b""); MAX_FILES + 1];
        assert_eq!(Order::new(Tool::Unknown, &[]).iter().count(), 0);
        assert_eq!(Order::new(Tool::Unknown, &files[..1]).iter().count(), 1);
        let all = Order::new(Tool::SystemdSysctl, &files);
        assert_eq!(all.iter().last(), Some(31));
        assert_eq!(all.iter().count(), MAX_FILES);
    }
}
