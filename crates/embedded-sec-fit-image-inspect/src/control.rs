//! The control device tree of U-Boot, which holds the public keys.

use crate::algorithm::{PublicKeyAlgorithm, SignatureAlgorithm};
use crate::error::Error;
use crate::text::{Name, Text};
use crate::tree::{Node, Number, Tree};

/// How many of the required keys must have signed a configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequiredMode<'a> {
    /// All of them. The default without `required-mode`.
    All,
    /// One is enough.
    Any,
    /// A value that U-Boot does not know. It then asks for all.
    Unrecognised(Text<'a>),
}

/// What a key is required for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Required<'a> {
    /// No `required` property. U-Boot does not insist on the key.
    No,
    /// `conf`: the chosen configuration must be signed.
    Configuration,
    /// `image`: every image must be signed.
    Image,
    /// Another value. U-Boot treats the key like one that is not required.
    Unrecognised(Text<'a>),
}

/// The control device tree.
#[derive(Debug, Clone, Copy)]
pub struct ControlTree<'a> {
    tree: Tree<'a>,
    signature: Option<Node<'a>>,
}

impl<'a> ControlTree<'a> {
    /// Reads the device tree at the start of `data`.
    ///
    /// # Errors
    ///
    /// See [`Tree::parse`].
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let tree = Tree::parse(data)?;
        Ok(Self { tree, signature: tree.root().child(b"signature") })
    }

    /// The device tree.
    #[must_use]
    pub const fn tree(&self) -> &Tree<'a> {
        &self.tree
    }

    /// The `/signature` node.
    #[must_use]
    pub const fn signature_node(&self) -> Option<Node<'a>> {
        self.signature
    }

    /// All keys: every subnode of `/signature`.
    pub fn keys(&self) -> impl Iterator<Item = Key<'a>> + 'a {
        self.signature.into_iter().flat_map(|node| node.children()).map(Key)
    }

    /// `required-mode`.
    #[must_use]
    pub fn required_mode(&self) -> RequiredMode<'a> {
        let text = self
            .signature
            .map_or(Text::Missing, |node| node.text("required-mode"));
        match text.value().map(|name| name.as_bytes()) {
            Some(b"any") => RequiredMode::Any,
            Some(b"all") => RequiredMode::All,
            _ if text == Text::Missing => RequiredMode::All,
            _ => RequiredMode::Unrecognised(text),
        }
    }
}

/// A public key in the control device tree.
#[derive(Debug, Clone, Copy)]
pub struct Key<'a>(Node<'a>);

impl<'a> Key<'a> {
    /// The node.
    #[must_use]
    pub const fn node(&self) -> Node<'a> {
        self.0
    }

    /// Name of the node, usually `key-` and the name of the key.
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

    /// `key-name-hint`.
    #[must_use]
    pub fn key_name_hint(&self) -> Text<'a> {
        self.0.text("key-name-hint")
    }

    /// `required`.
    #[must_use]
    pub fn required(&self) -> Required<'a> {
        let text = self.0.text("required");
        match text.value().map(|name| name.as_bytes()) {
            Some(b"conf") => Required::Configuration,
            Some(b"image") => Required::Image,
            _ if text == Text::Missing => Required::No,
            _ => Required::Unrecognised(text),
        }
    }

    /// `rsa,num-bits`.
    #[must_use]
    pub fn rsa_bits(&self) -> Number {
        self.0.number("rsa,num-bits")
    }

    /// Whether the key has all properties that its algorithm needs, and an RSA key the length that `algo`
    /// names. `None` if the algorithm is not known. The numbers themselves are not checked.
    #[must_use]
    pub fn is_complete(&self) -> Option<bool> {
        const RSA: [&str; 4] = ["rsa,modulus", "rsa,exponent", "rsa,r-squared", "rsa,n0-inverse"];
        const ECDSA: [&str; 3] = ["ecdsa,curve", "ecdsa,x-point", "ecdsa,y-point"];
        let present = |names: &[&str]| {
            names
                .iter()
                .all(|name| self.0.property(name).is_some_and(|value| !value.is_empty()))
        };
        match self.algorithm()?.public_key {
            PublicKeyAlgorithm::Rsa(bits) => {
                Some(self.rsa_bits() == Number::Value(bits) && present(&RSA))
            }
            PublicKeyAlgorithm::Ecdsa256
            | PublicKeyAlgorithm::Ecdsa384
            | PublicKeyAlgorithm::Ecdsa521 => Some(present(&ECDSA)),
            PublicKeyAlgorithm::Other(_) => None,
        }
    }
}
