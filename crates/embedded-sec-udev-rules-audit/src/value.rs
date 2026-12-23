//! Text that udev inserts into values: `$attr{serial}`, `%k` and others.

use core::ops::Range;

use crate::finding::TextSource;

/// What a substitution inserts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Meaning {
    /// Names and numbers that the kernel or udev chooses.
    Kernel,
    /// The path of the device file, or its name.
    DeviceFile,
    Text(TextSource),
    /// udev does not know it, and the value ends here.
    Invalid,
}

/// A substitution and its place in the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Substitution {
    pub(crate) place: Range<usize>,
    pub(crate) meaning: Meaning,
}

/// The kinds of substitution, before their name in braces is judged.
#[derive(Clone, Copy)]
enum Form {
    Kernel,
    DeviceFile,
    Links,
    /// `$attr{...}`
    Attribute,
    /// `$env{...}`
    Property,
    /// `$result`, with a part in braces or without.
    Result,
}

/// Names behind `$`. A name precedes others that begin like it.
const LONG: [(&[u8], Form); 17] = [
    (b"kernel", Form::Kernel),
    (b"number", Form::Kernel),
    (b"devpath", Form::Kernel),
    (b"devnode", Form::DeviceFile),
    (b"tempnode", Form::DeviceFile),
    (b"id", Form::Kernel),
    (b"driver", Form::Kernel),
    (b"attr", Form::Attribute),
    (b"sysfs", Form::Attribute),
    (b"env", Form::Property),
    (b"major", Form::Kernel),
    (b"minor", Form::Kernel),
    (b"result", Form::Result),
    (b"parent", Form::Kernel),
    (b"name", Form::Kernel),
    (b"links", Form::Links),
    (b"root", Form::Kernel),
];

const fn short(letter: u8) -> Option<Form> {
    Some(match letter {
        b'k' | b'n' | b'p' | b'b' | b'd' | b'M' | b'm' | b'P' | b'D' | b'r' | b'S' => Form::Kernel,
        b'N' => Form::DeviceFile,
        b's' => Form::Attribute,
        b'E' => Form::Property,
        b'c' => Form::Result,
        b'L' => Form::Links,
        _ => return None,
    })
}

/// The substitutions of a value. `$$` and `%%` stand for the characters and are left
/// out.
pub(crate) struct Substitutions<'a> {
    text: &'a [u8],
    at: usize,
}

impl<'a> Substitutions<'a> {
    pub(crate) const fn new(text: &'a [u8]) -> Self {
        Self { text, at: 0 }
    }
}

impl Iterator for Substitutions<'_> {
    type Item = Substitution;

    fn next(&mut self) -> Option<Substitution> {
        loop {
            let rest = self.text.get(self.at..)?;
            let start = self
                .at
                .saturating_add(rest.iter().position(|byte| matches!(byte, b'$' | b'%'))?);
            let sign = self.text.get(start).copied();
            let name = self.text.get(start.saturating_add(1)..).unwrap_or_default();
            if name.first().copied() == sign {
                self.at = start.saturating_add(2);
                continue;
            }
            let (meaning, length) = read(sign == Some(b'%'), name);
            self.at = start.saturating_add(1).saturating_add(length);
            return Some(Substitution {
                place: start..self.at,
                meaning,
            });
        }
    }
}

/// Reads what follows `$` or `%`. Returns how much belongs to it.
fn read(is_short: bool, text: &[u8]) -> (Meaning, usize) {
    const INVALID: (Meaning, usize) = (Meaning::Invalid, 0);
    let found = if is_short {
        text.first()
            .and_then(|letter| short(*letter))
            .map(|form| (form, 1))
    } else if text.starts_with(b"sys") && !text.starts_with(b"sysfs") {
        Some((Form::Kernel, 3))
    } else {
        LONG.iter()
            .find(|(name, _)| text.starts_with(name))
            .map(|(name, form)| (*form, name.len()))
    };
    let Some((form, length)) = found else {
        return INVALID;
    };
    let braces = match text.get(length..) {
        Some([b'{', rest @ ..]) => rest
            .iter()
            .position(|byte| *byte == b'}')
            .and_then(|end| rest.get(..end)),
        _ => None,
    };
    let with_braces = braces.map_or(length, |name| {
        length.saturating_add(name.len()).saturating_add(2)
    });
    match (form, braces) {
        (Form::Attribute, Some(name)) if !name.is_empty() => (attribute(name), with_braces),
        (Form::Property, Some(name)) if !name.is_empty() => (property(name), with_braces),
        (Form::Attribute | Form::Property, _) => INVALID,
        (Form::Result, _) => (Meaning::Text(TextSource::Unknown), with_braces),
        // What the rules made of properties.
        (Form::Links, _) => (Meaning::Text(TextSource::Cleaned), length),
        (Form::Kernel, _) => (Meaning::Kernel, length),
        (Form::DeviceFile, _) => (Meaning::DeviceFile, length),
    }
}

/// Attributes with numbers or words of the kernel. `modalias` is here because the kernel
/// makes it from numbers and filtered text.
const KERNEL_ATTRIBUTES: [&[u8]; 29] = [
    b"address",
    b"authorized",
    b"bConfigurationValue",
    b"bDeviceClass",
    b"bDeviceProtocol",
    b"bDeviceSubClass",
    b"bInterfaceClass",
    b"bInterfaceNumber",
    b"bInterfaceProtocol",
    b"bInterfaceSubClass",
    b"bcdDevice",
    b"busnum",
    b"dev",
    b"dev_id",
    b"dev_port",
    b"devnum",
    b"devpath",
    b"idProduct",
    b"idVendor",
    b"ifindex",
    b"index",
    b"modalias",
    b"partition",
    b"range",
    b"removable",
    b"ro",
    b"size",
    b"speed",
    b"start",
];

/// Attributes with text that the device, a medium or a peer chooses.
const DEVICE_ATTRIBUTES: [&[u8]; 20] = [
    b"configuration",
    // Thunderbolt.
    b"device_name",
    b"firmware_rev",
    b"interface",
    b"label",
    b"manufacturer",
    b"model",
    b"name",
    b"partition_name",
    b"phys",
    b"product",
    b"product_name",
    b"rev",
    b"serial",
    b"sn",
    b"uevent",
    b"uniq",
    b"vendor",
    b"vendor_name",
    b"wwid",
];

fn attribute(name: &[u8]) -> Meaning {
    // Also `[dmi/id]product_name`.
    let last = name
        .rsplit(|byte| matches!(byte, b'/' | b']'))
        .next()
        .unwrap_or_default();
    if KERNEL_ATTRIBUTES.contains(&last) {
        Meaning::Kernel
    } else if DEVICE_ATTRIBUTES.contains(&last) {
        Meaning::Text(TextSource::Device)
    } else {
        Meaning::Text(TextSource::Unknown)
    }
}

/// Properties with names, numbers or fixed words.
const KERNEL_PROPERTIES: [&[u8]; 27] = [
    b"ACTION",
    b"BUSNUM",
    b"DEVNUM",
    b"DEVPATH",
    b"DEVTYPE",
    b"DISKSEQ",
    b"DRIVER",
    b"IFINDEX",
    b"ID_BUS",
    b"ID_FS_TYPE",
    b"ID_FS_USAGE",
    b"ID_MODEL_ID",
    b"ID_PATH",
    b"ID_PATH_TAG",
    b"ID_SEAT",
    b"ID_TYPE",
    b"ID_USB_DRIVER",
    b"ID_USB_INTERFACE_NUM",
    b"ID_VENDOR_ID",
    b"INTERFACE",
    b"MAJOR",
    b"MINOR",
    b"MODALIAS",
    b"PARTN",
    b"PRODUCT",
    b"SEQNUM",
    b"SUBSYSTEM",
];

/// Properties with text that the device, a medium or a peer chooses.
///
/// Rules of systemd set the ones with `ID_` from attributes such as `serial`, and udev
/// replaces nothing in `ENV{}` by itself.
const DEVICE_PROPERTIES: [&[u8]; 13] = [
    b"HID_NAME",
    b"HID_PHYS",
    b"HID_UNIQ",
    b"ID_MODEL",
    b"ID_NAME",
    b"ID_REVISION",
    b"ID_SERIAL",
    b"ID_SERIAL_SHORT",
    b"ID_WWN",
    b"NAME",
    b"PARTNAME",
    b"PHYS",
    b"UNIQ",
];

fn property(name: &[u8]) -> Meaning {
    if name == b"DEVNAME" {
        Meaning::DeviceFile
    } else if KERNEL_PROPERTIES.contains(&name) {
        Meaning::Kernel
    } else if DEVICE_PROPERTIES.contains(&name) {
        Meaning::Text(TextSource::Device)
    } else if name.starts_with(b"ID_") && !name.starts_with(b"ID_V4L_") {
        Meaning::Text(TextSource::Cleaned)
    } else {
        Meaning::Text(TextSource::Unknown)
    }
}

/// Whether the value has a substitution or an escaped `$` or `%`.
pub(crate) fn has_signs(text: &[u8]) -> bool {
    text.iter().any(|byte| matches!(byte, b'$' | b'%'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::{String, ToString};
    use std::vec::Vec;

    /// The substitutions as text with their meaning.
    fn found(text: &str) -> Vec<(String, Meaning)> {
        Substitutions::new(text.as_bytes())
            .map(|part| (text[part.place].to_string(), part.meaning))
            .collect()
    }

    fn only(text: &str) -> Meaning {
        let found = found(text);
        assert_eq!(found.len(), 1, "{text}");
        assert_eq!(found[0].0, text);
        found[0].1
    }

    #[test]
    fn meanings() {
        let device = Meaning::Text(TextSource::Device);
        let unknown = Meaning::Text(TextSource::Unknown);
        let cleaned = Meaning::Text(TextSource::Cleaned);
        for (text, meaning) in [
            ("%k", Meaning::Kernel),
            ("$kernel", Meaning::Kernel),
            ("$sys", Meaning::Kernel),
            ("$devnode", Meaning::DeviceFile),
            ("$env{DEVNAME}", Meaning::DeviceFile),
            ("%N", Meaning::DeviceFile),
            ("$attr{serial}", device),
            ("%s{../product}", device),
            ("$sysfs{serial}", device),
            ("$attr{[dmi/id]product_name}", device),
            ("$attr{idVendor}", Meaning::Kernel),
            ("$env{MODALIAS}", Meaning::Kernel),
            ("$attr{other}", unknown),
            ("%c", unknown),
            ("%c{2+}", unknown),
            ("$result{1}", unknown),
            ("%E{ID_FS_LABEL}", cleaned),
            ("$env{ID_SERIAL}", device),
            ("$env{ID_MODEL}", device),
            ("$env{ID_MODEL_ENC}", cleaned),
            ("$env{ID_V4L_PRODUCT}", unknown),
            ("$attr{device_name}", device),
            ("$env{ID_BUS}", Meaning::Kernel),
            ("$env{PARTNAME}", device),
            ("$env{OTHER}", unknown),
            ("$links", cleaned),
        ] {
            assert_eq!(only(text), meaning, "{text}");
        }
    }

    #[test]
    fn places() {
        assert_eq!(
            found("a%%b$$c-$name-%n/x"),
            [
                ("$name".to_string(), Meaning::Kernel),
                ("%n".to_string(), Meaning::Kernel)
            ]
        );
        for text in ["", "abc", "100%%", "$$HOME"] {
            assert!(found(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn invalid_forms() {
        for text in ["$HOME", "%", "$", "%x", "$attr", "$attr{}", "$attr{a", "%s", "%E{}"] {
            let found = found(text);
            assert_eq!(found[0].1, Meaning::Invalid, "{text}");
        }
        // What follows is still looked at.
        assert_eq!(found("$HOME/%k").len(), 2);
    }
}
