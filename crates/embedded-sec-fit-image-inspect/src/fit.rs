//! Images, configurations and signatures of a FIT.

use crate::algorithm::{HashAlgorithm, SignatureAlgorithm};
use crate::error::Error;
use crate::text::{List, Name, Text};
use crate::tree::{Node, Number, Tree};

/// Prefix by which U-Boot recognises hash nodes.
const HASH_PREFIX: &[u8] = b"hash";
/// Prefix by which U-Boot recognises signature nodes.
const SIGNATURE_PREFIX: &[u8] = b"signature";

/// A FIT image: the tree with `/images` and `/configurations`.
///
/// Every function reads the input again and allocates nothing.
#[derive(Debug, Clone, Copy)]
pub struct Fit<'a> {
    tree: Tree<'a>,
    images: Option<Node<'a>>,
    configurations: Option<Node<'a>>,
}

impl<'a> Fit<'a> {
    /// Reads the device tree at the start of `data`. External image data may follow it.
    ///
    /// Any device tree is accepted; missing nodes show up as findings of [`crate::inspect`].
    ///
    /// # Errors
    ///
    /// See [`Tree::parse`].
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let tree = Tree::parse(data)?;
        let root = tree.root();
        Ok(Self {
            tree,
            images: root.child(b"images"),
            configurations: root.child(b"configurations"),
        })
    }

    /// The device tree.
    #[must_use]
    pub const fn tree(&self) -> &Tree<'a> {
        &self.tree
    }

    /// The `/images` node.
    #[must_use]
    pub const fn images_node(&self) -> Option<Node<'a>> {
        self.images
    }

    /// The `/configurations` node.
    #[must_use]
    pub const fn configurations_node(&self) -> Option<Node<'a>> {
        self.configurations
    }

    /// All images in the order of the input.
    pub fn images(&self) -> impl Iterator<Item = Image<'a>> + 'a {
        self.images.into_iter().flat_map(|node| node.children()).map(Image)
    }

    /// All configurations in the order of the input.
    pub fn configurations(&self) -> impl Iterator<Item = Configuration<'a>> + 'a {
        self.configurations
            .into_iter()
            .flat_map(|node| node.children())
            .map(Configuration)
    }

    /// The image that U-Boot finds for `name`.
    #[must_use]
    pub fn image(&self, name: &[u8]) -> Option<Image<'a>> {
        self.images?.child(name).map(Image)
    }

    /// The value of `default`, unchanged.
    #[must_use]
    pub fn default_name(&self) -> Text<'a> {
        self.configurations
            .map_or(Text::Missing, |node| node.text("default"))
    }

    /// The configuration that `default` leads to. As in U-Boot, the name ends at the first `#`.
    #[must_use]
    pub fn default_configuration(&self) -> Option<Configuration<'a>> {
        let name = self.default_name().value()?;
        let wanted = name.as_bytes().split(|byte| *byte == b'#').next()?;
        self.configurations?.child(wanted).map(Configuration)
    }

    /// Where the data of `image` is.
    #[must_use]
    pub fn image_data(&self, image: &Image<'_>) -> ImageData {
        let total = u64::from(self.tree.header().total_size);
        let input = u64::try_from(self.tree.input_len()).unwrap_or(u64::MAX);
        let node = &image.0;
        let embedded = node.property("data");
        let position = node.number("data-position");
        let offset = node.number("data-offset");
        let size = node.number("data-size");

        // U-Boot tries `data-position`, then `data-offset`, then `data`.
        let (source, start) = match (position, offset) {
            (Number::Value(position), _) => (DataSource::Position, u64::from(position)),
            // `data-offset` counts from the end of the tree, rounded up to four bytes.
            (_, Number::Value(offset)) => (
                DataSource::Offset,
                total.saturating_add(3) / 4 * 4 + u64::from(offset),
            ),
            _ if embedded.is_some() => (DataSource::Embedded, 0),
            _ => (DataSource::Missing, 0),
        };
        let external = matches!(source, DataSource::Position | DataSource::Offset);
        let len = match (source, size) {
            (DataSource::Embedded, _) => {
                embedded.map(|data| u64::try_from(data.len()).unwrap_or(u64::MAX))
            }
            (DataSource::Position | DataSource::Offset, Number::Value(size)) => {
                Some(u64::from(size))
            }
            _ => None,
        };
        let sources = [
            embedded.is_some(),
            position != Number::Missing,
            offset != Number::Missing,
        ];
        ImageData {
            source,
            start: external.then_some(start),
            len,
            contradictory: sources.iter().filter(|present| **present).count() > 1
                || [position, offset, size].contains(&Number::Malformed)
                || (external && size == Number::Missing),
            inside_tree: external && start < total,
            inside_input: match (source, len) {
                (DataSource::Missing, _) | (_, None) => None,
                (DataSource::Embedded, _) => Some(true),
                (_, Some(len)) => Some(start.saturating_add(len) <= input),
            },
        }
    }
}

/// Which property says where the data of an image is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DataSource {
    /// None.
    Missing,
    /// `data`: the data is in the tree.
    Embedded,
    /// `data-position`: counted from the start of the FIT, as U-Boot does it. The FIT specification calls
    /// the value a machine address.
    Position,
    /// `data-offset`: counted from the end of the tree.
    Offset,
}

/// Where the data of an image is. See [`Fit::image_data`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ImageData {
    /// The property that U-Boot uses.
    pub source: DataSource,
    /// First byte of external data, counted from the start of the FIT.
    pub start: Option<u64>,
    /// Length in bytes, if it is known.
    pub len: Option<u64>,
    /// There is more than one source, a property of the wrong length, or external data without a size.
    pub contradictory: bool,
    /// External data starts before the end of the tree.
    pub inside_tree: bool,
    /// Whether all of the data is in the supplied bytes. `None` if there is no data or no length.
    pub inside_input: Option<bool>,
}

/// An image under `/images`.
#[derive(Debug, Clone, Copy)]
pub struct Image<'a>(Node<'a>);

impl<'a> Image<'a> {
    /// The node.
    #[must_use]
    pub const fn node(&self) -> Node<'a> {
        self.0
    }

    /// Name of the node.
    #[must_use]
    pub const fn name(&self) -> Name<'a> {
        self.0.name()
    }

    /// `type`, such as `kernel`, `flat_dt`, `ramdisk` or `firmware`.
    #[must_use]
    pub fn image_type(&self) -> Text<'a> {
        self.0.text("type")
    }

    /// `arch`, such as `arm64`.
    #[must_use]
    pub fn arch(&self) -> Text<'a> {
        self.0.text("arch")
    }

    /// `os`, such as `linux`.
    #[must_use]
    pub fn os(&self) -> Text<'a> {
        self.0.text("os")
    }

    /// `compression`, such as `none` or `gzip`.
    #[must_use]
    pub fn compression(&self) -> Text<'a> {
        self.0.text("compression")
    }

    /// Hash nodes: subnodes whose name starts with `hash`.
    pub fn hashes(&self) -> impl Iterator<Item = HashNode<'a>> + 'a {
        with_prefix(self.0, HASH_PREFIX).map(HashNode)
    }

    /// Signature nodes: subnodes whose name starts with `signature`.
    pub fn signatures(&self) -> impl Iterator<Item = Signature<'a>> + 'a {
        with_prefix(self.0, SIGNATURE_PREFIX).map(Signature)
    }

    /// The `dm-verity` node of a file system image.
    #[must_use]
    pub fn dm_verity(&self) -> Option<Node<'a>> {
        self.0.child(b"dm-verity")
    }

    /// The `cipher` node of an encrypted image.
    #[must_use]
    pub fn cipher(&self) -> Option<Node<'a>> {
        self.0.child(b"cipher")
    }

    /// OS-request nodes: subnodes with a `compatible` that starts with `vbe,`.
    pub fn os_requests(&self) -> impl Iterator<Item = Node<'a>> + 'a {
        self.0.children().filter(|node| {
            node.property("compatible")
                .is_some_and(|value| value.starts_with(b"vbe,"))
        })
    }
}

fn with_prefix<'a>(node: Node<'a>, prefix: &'static [u8]) -> impl Iterator<Item = Node<'a>> + 'a {
    node.children()
        .filter(move |child| child.name().as_bytes().starts_with(prefix))
}

/// A hash node of an image.
#[derive(Debug, Clone, Copy)]
pub struct HashNode<'a>(Node<'a>);

impl<'a> HashNode<'a> {
    /// The node.
    #[must_use]
    pub const fn node(&self) -> Node<'a> {
        self.0
    }

    /// Name of the node.
    #[must_use]
    pub const fn name(&self) -> Name<'a> {
        self.0.name()
    }

    /// The algorithm. `None` if `algo` is missing or not terminated.
    #[must_use]
    pub fn algorithm(&self) -> Option<HashAlgorithm<'a>> {
        self.0.text("algo").value().map(HashAlgorithm::from_name)
    }

    /// The stored hash value. This crate does not compare it with the data.
    #[must_use]
    pub fn value(&self) -> Option<&'a [u8]> {
        self.0.property("value").filter(|value| !value.is_empty())
    }

    /// Whether `uboot-ignore` makes U-Boot skip this hash: four bytes that are not all zero.
    #[must_use]
    pub fn is_ignored(&self) -> bool {
        matches!(self.0.number("uboot-ignore"), Number::Value(value) if value != 0)
    }
}

/// A configuration under `/configurations`.
#[derive(Debug, Clone, Copy)]
pub struct Configuration<'a>(Node<'a>);

impl<'a> Configuration<'a> {
    /// The node.
    #[must_use]
    pub const fn node(&self) -> Node<'a> {
        self.0
    }

    /// Name of the node.
    #[must_use]
    pub const fn name(&self) -> Name<'a> {
        self.0.name()
    }

    /// `description`.
    #[must_use]
    pub fn description(&self) -> Text<'a> {
        self.0.text("description")
    }

    /// `compatible`: the boards the configuration is for.
    #[must_use]
    pub fn compatible(&self) -> List<'a> {
        self.0.list("compatible")
    }

    /// Every property except `description`, `compatible`, `cmdline`, `load-only` and `default`. The FIT
    /// specification says that all of them name images (`default` is skipped by U-Boot only).
    ///
    /// If a property occurs twice, both are returned. U-Boot uses the first.
    pub fn references(&self) -> impl Iterator<Item = ReferenceProperty<'a>> + 'a {
        self.0.properties().filter_map(|property| {
            let name = property.name();
            Some(ReferenceProperty {
                kind: ReferenceKind::from_name(name)?,
                name,
                images: List::from_property(Some(property.value())),
            })
        })
    }

    /// Signature nodes: subnodes whose name starts with `signature`.
    pub fn signatures(&self) -> impl Iterator<Item = Signature<'a>> + 'a {
        with_prefix(self.0, SIGNATURE_PREFIX).map(Signature)
    }
}

/// A property of a configuration that names images.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferenceProperty<'a> {
    /// What the images are used for.
    pub kind: ReferenceKind,
    /// Name of the property.
    pub name: Name<'a>,
    /// Names of the images. Look them up with [`Fit::image`].
    pub images: List<'a>,
}

/// What a configuration uses an image for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ReferenceKind {
    /// `kernel`.
    Kernel,
    /// `fdt`: base device tree and overlays.
    Fdt,
    /// `ramdisk`.
    Ramdisk,
    /// `firmware`.
    Firmware,
    /// `loadables`.
    Loadables,
    /// `setup`.
    Setup,
    /// `fpga`.
    Fpga,
    /// `standalone`.
    Standalone,
    /// `script`.
    Script,
    /// `tfa-bl31`.
    TfaBl31,
    /// `tee`.
    Tee,
    /// `logos`.
    Logos,
    /// A property that neither the FIT specification nor U-Boot names.
    Other,
}

impl ReferenceKind {
    /// `None` for properties that do not name images.
    fn from_name(name: Name<'_>) -> Option<Self> {
        Some(match name.as_bytes() {
            b"description" | b"compatible" | b"cmdline" | b"load-only" | b"default" => return None,
            b"kernel" => Self::Kernel,
            b"fdt" => Self::Fdt,
            b"ramdisk" => Self::Ramdisk,
            b"firmware" => Self::Firmware,
            b"loadables" => Self::Loadables,
            b"setup" => Self::Setup,
            b"fpga" => Self::Fpga,
            b"standalone" => Self::Standalone,
            b"script" => Self::Script,
            b"tfa-bl31" => Self::TfaBl31,
            b"tee" => Self::Tee,
            b"logos" => Self::Logos,
            _ => Self::Other,
        })
    }
}

/// Padding of an RSA signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Padding<'a> {
    /// No `padding` property. It then means PKCS #1 v1.5.
    Default,
    /// `pkcs-1.5`.
    Pkcs1V15,
    /// `pss`.
    Pss,
    /// Another value, or a value without a terminator.
    Other(Text<'a>),
}

/// The part of the strings block that a configuration signature covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashedStrings {
    /// The property does not exist.
    Missing,
    /// The property is shorter than two numbers.
    Malformed,
    /// Start and size. U-Boot ignores the start and begins at 0.
    Region {
        /// First byte.
        start: u32,
        /// Number of bytes.
        size: u32,
    },
}

/// A signature node of an image or a configuration.
///
/// **Nothing here says that a signature is valid.** This crate does not verify signatures.
#[derive(Debug, Clone, Copy)]
pub struct Signature<'a>(Node<'a>);

impl<'a> Signature<'a> {
    /// The node.
    #[must_use]
    pub const fn node(&self) -> Node<'a> {
        self.0
    }

    /// Name of the node.
    #[must_use]
    pub const fn name(&self) -> Name<'a> {
        self.0.name()
    }

    /// `algo` as it is written.
    #[must_use]
    pub fn algorithm_text(&self) -> Text<'a> {
        self.0.text("algo")
    }

    /// `algo` taken apart. `None` if it is missing, not terminated, or has no comma.
    #[must_use]
    pub fn algorithm(&self) -> Option<SignatureAlgorithm<'a>> {
        SignatureAlgorithm::from_name(self.algorithm_text().value()?)
    }

    /// `key-name-hint`. It is not protected and does not prove which key was used.
    #[must_use]
    pub fn key_name_hint(&self) -> Text<'a> {
        self.0.text("key-name-hint")
    }

    /// `padding`.
    #[must_use]
    pub fn padding(&self) -> Padding<'a> {
        match self.0.text("padding") {
            Text::Missing => Padding::Default,
            text => match text.value().map(|name| name.as_bytes()) {
                Some(b"pkcs-1.5") => Padding::Pkcs1V15,
                Some(b"pss") => Padding::Pss,
                _ => Padding::Other(text),
            },
        }
    }

    /// The signature bytes, if there are any. A node without a value is a template that nobody signed.
    #[must_use]
    pub fn value(&self) -> Option<&'a [u8]> {
        self.0.property("value").filter(|value| !value.is_empty())
    }

    /// `hashed-nodes`: paths of the nodes that the signer says it covered. The property itself is not
    /// protected by the signature.
    #[must_use]
    pub fn hashed_nodes(&self) -> List<'a> {
        self.0.list("hashed-nodes")
    }

    /// `sign-images`: configuration properties whose images the signer was asked to cover.
    #[must_use]
    pub fn sign_images(&self) -> List<'a> {
        self.0.list("sign-images")
    }

    /// `hashed-strings`.
    #[must_use]
    pub fn hashed_strings(&self) -> HashedStrings {
        let Some(value) = self.0.property("hashed-strings") else {
            return HashedStrings::Missing;
        };
        let word = |index: usize| {
            let raw = value.get(index..)?.first_chunk::<4>()?;
            Some(u32::from_be_bytes(*raw))
        };
        match (word(0), word(4)) {
            (Some(start), Some(size)) => HashedStrings::Region { start, size },
            _ => HashedStrings::Malformed,
        }
    }

    /// Whether `hashed-nodes` lists the node with these path components. No components mean the root.
    /// `None` if there is no readable list.
    #[must_use]
    pub fn lists_node(&self, path: &[Name<'_>]) -> Option<bool> {
        let List::Strings(mut entries) = self.hashed_nodes() else {
            return None;
        };
        Some(entries.any(|entry| is_path(entry.as_bytes(), path)))
    }
}

/// Whether `text` is the absolute path with these components.
fn is_path(text: &[u8], components: &[Name<'_>]) -> bool {
    if components.is_empty() {
        return text == b"/";
    }
    let mut rest = text;
    for component in components {
        let tail = rest
            .strip_prefix(b"/")
            .and_then(|rest| rest.strip_prefix(component.as_bytes()));
        match tail {
            Some(tail) => rest = tail,
            None => return false,
        }
    }
    rest.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_compared_component_by_component() {
        let images = Name::new(b"images");
        let kernel = Name::new(b"kernel");
        assert!(is_path(b"/", &[]));
        assert!(!is_path(b"", &[]));
        assert!(is_path(b"/images/kernel", &[images, kernel]));
        assert!(!is_path(b"/images/kernel-1", &[images, kernel]));
        assert!(!is_path(b"/images/kernel/hash-1", &[images, kernel]));
        assert!(!is_path(b"/images/kernel/", &[images, kernel]));
        assert!(!is_path(b"images/kernel", &[images, kernel]));
        assert!(!is_path(b"/images", &[images, kernel]));
    }

    #[test]
    fn metadata_properties_are_not_references() {
        for name in ["description", "compatible", "cmdline", "load-only", "default"] {
            assert_eq!(ReferenceKind::from_name(Name::new(name.as_bytes())), None);
        }
        assert_eq!(
            ReferenceKind::from_name(Name::new(b"tfa-bl31")),
            Some(ReferenceKind::TfaBl31)
        );
        assert_eq!(
            ReferenceKind::from_name(Name::new(b"Kernel")),
            Some(ReferenceKind::Other)
        );
    }
}
