//! A small walker for flattened device trees of version 17.
//!
//! It shows nodes and properties in the order of the input, duplicates included, and looks things up by
//! the rules of libfdt, because that is what U-Boot uses. It does not allocate or recurse.

use crate::error::{Block, Error};
use crate::text::{until_nul, List, Name, Text};

/// Magic number at the start of a flattened device tree.
pub const FDT_MAGIC: u32 = 0xd00d_feed;

/// Longest property name that is read. The Devicetree Specification allows 31 characters.
pub const MAX_PROPERTY_NAME: usize = 255;

/// Bytes of the header of version 17.
const HEADER_LEN: usize = 40;
const VERSION: u32 = 17;

const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROPERTY: u32 = 3;
const NOP: u32 = 4;
const END: u32 = 9;

/// Bytes of text that count as one unit of work.
const BYTES_PER_UNIT: usize = 16;

/// Work for reading `len` bytes of text.
pub(crate) fn units(len: usize) -> u64 {
    u64::try_from(len / BYTES_PER_UNIT).unwrap_or(u64::MAX)
}

/// The big-endian `u32` at `offset`, if all four bytes exist.
fn be32(data: &[u8], offset: usize) -> Option<u32> {
    let raw = data.get(offset..)?.first_chunk::<4>()?;
    Some(u32::from_be_bytes(*raw))
}

/// The next multiple of four. Offsets stay below `i32::MAX`, so nothing saturates.
const fn align4(offset: usize) -> usize {
    offset.saturating_add(3) & !3
}

/// Header fields of a flattened device tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Header {
    /// Size of the whole tree in bytes.
    pub total_size: u32,
    /// Offset of the structure block.
    pub structure_offset: u32,
    /// Size of the structure block.
    pub structure_size: u32,
    /// Offset of the strings block.
    pub strings_offset: u32,
    /// Size of the strings block.
    pub strings_size: u32,
    /// Format version.
    pub version: u32,
    /// Lowest compatible format version.
    pub last_compatible_version: u32,
}

/// What is wrong with a structure block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DefectKind {
    /// The block ends inside a token, or without an end token.
    Truncated,
    /// A token with an unknown number.
    UnknownToken(u32),
    /// The name of a property is outside the strings block, not terminated, or longer than
    /// [`MAX_PROPERTY_NAME`].
    PropertyName,
    /// A property outside every node.
    PropertyOutsideNode,
    /// The root node has a name.
    RootName,
    /// Another node after the root node.
    SecondRoot,
    /// The end of a node that was never opened.
    UnexpectedNodeEnd,
    /// The end token while a node is still open.
    UnexpectedEnd,
}

/// The first defect of a structure block. Nothing after it is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Defect {
    /// What is wrong.
    pub kind: DefectKind,
    /// Where, as an offset in the structure block.
    pub offset: usize,
}

/// Nodes that share a trait: how many, and the name of the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Marked<'a> {
    /// Name of the first such node.
    pub first: Name<'a>,
    /// Number of nodes (or properties, see the function that returns this).
    pub count: u32,
}

fn mark<'a>(slot: &mut Option<Marked<'a>>, name: Name<'a>) {
    match slot {
        Some(marked) => marked.count = marked.count.saturating_add(1),
        None => *slot = Some(Marked { first: name, count: 1 }),
    }
}

/// The two blocks that every node refers to.
#[derive(Clone, Copy)]
struct Blocks<'a> {
    structure: &'a [u8],
    strings: &'a [u8],
}

enum Token<'a> {
    BeginNode(Name<'a>),
    EndNode,
    Property { name_offset: u32, value: &'a [u8] },
    Nop,
    End,
}

impl<'a> Blocks<'a> {
    fn structure_from(&self, offset: usize, skip: usize) -> Option<&'a [u8]> {
        self.structure.get(offset.checked_add(skip)?..)
    }

    /// The token at `offset` and the offset of the next one, which is always larger.
    fn token(&self, offset: usize) -> Result<(Token<'a>, usize), DefectKind> {
        let tag = be32(self.structure, offset).ok_or(DefectKind::Truncated)?;
        let after_tag = offset.saturating_add(4);
        match tag {
            BEGIN_NODE => {
                let name = self
                    .structure_from(offset, 4)
                    .and_then(until_nul)
                    .ok_or(DefectKind::Truncated)?;
                let end = after_tag.saturating_add(name.len()).saturating_add(1);
                Ok((Token::BeginNode(Name::new(name)), align4(end)))
            }
            END_NODE => Ok((Token::EndNode, after_tag)),
            PROPERTY => {
                let len = be32(self.structure, after_tag)
                    .and_then(|len| usize::try_from(len).ok())
                    .ok_or(DefectKind::Truncated)?;
                let name_offset = be32(self.structure, offset.saturating_add(8))
                    .ok_or(DefectKind::Truncated)?;
                let value = self
                    .structure_from(offset, 12)
                    .and_then(|rest| rest.get(..len))
                    .ok_or(DefectKind::Truncated)?;
                let end = offset.saturating_add(12).saturating_add(len);
                Ok((Token::Property { name_offset, value }, align4(end)))
            }
            NOP => Ok((Token::Nop, after_tag)),
            END => Ok((Token::End, after_tag)),
            other => Err(DefectKind::UnknownToken(other)),
        }
    }

    /// The property name at `offset` in the strings block.
    fn property_name(&self, offset: u32) -> Option<Name<'a>> {
        let rest = self.strings.get(usize::try_from(offset).ok()?..)?;
        let window = rest.get(..=MAX_PROPERTY_NAME).unwrap_or(rest);
        until_nul(window).map(Name::new)
    }
}

/// Everything the first pass over the structure block learns.
struct Scan<'a> {
    defect: Option<Defect>,
    root: Option<Node<'a>>,
    nodes: u32,
    trailing: usize,
    unit_addresses: Option<Marked<'a>>,
    hidden_properties: Option<Marked<'a>>,
}

fn scan(blocks: Blocks<'_>) -> Scan<'_> {
    let mut result = Scan {
        defect: None,
        root: None,
        nodes: 0,
        trailing: 0,
        unit_addresses: None,
        hidden_properties: None,
    };
    let mut depth = 0u32;
    // Whether a subnode of the open node has ended, so that a property now comes too late.
    let mut after_subnode = false;
    let mut offset = 0usize;
    let defect = loop {
        let (token, next) = match blocks.token(offset) {
            Ok(read) => read,
            Err(kind) => break Some(kind),
        };
        match token {
            Token::BeginNode(name) => {
                if depth == 0 {
                    if result.root.is_some() {
                        break Some(DefectKind::SecondRoot);
                    }
                    if !name.as_bytes().is_empty() {
                        break Some(DefectKind::RootName);
                    }
                    result.root = Some(Node { blocks, name, body: next });
                }
                if name.as_bytes().contains(&b'@') {
                    mark(&mut result.unit_addresses, name);
                }
                depth = depth.saturating_add(1);
                result.nodes = result.nodes.saturating_add(1);
                after_subnode = false;
            }
            Token::EndNode => {
                if depth == 0 {
                    break Some(DefectKind::UnexpectedNodeEnd);
                }
                depth -= 1;
                after_subnode = true;
            }
            Token::Property { name_offset, .. } => {
                if depth == 0 {
                    break Some(DefectKind::PropertyOutsideNode);
                }
                let Some(name) = blocks.property_name(name_offset) else {
                    break Some(DefectKind::PropertyName);
                };
                if after_subnode {
                    mark(&mut result.hidden_properties, name);
                }
            }
            Token::Nop => {}
            Token::End => {
                if depth != 0 || result.root.is_none() {
                    break Some(DefectKind::UnexpectedEnd);
                }
                result.trailing = blocks.structure.len().saturating_sub(next);
                break None;
            }
        }
        offset = next;
    };
    result.defect = defect.map(|kind| Defect { kind, offset });
    result
}

/// A flattened device tree with a readable header.
#[derive(Clone, Copy)]
pub struct Tree<'a> {
    header: Header,
    input_len: usize,
    root: Node<'a>,
    nodes: u32,
    defect: Option<Defect>,
    trailing: usize,
    unit_addresses: Option<Marked<'a>>,
    hidden_properties: Option<Marked<'a>>,
}

impl core::fmt::Debug for Tree<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tree")
            .field("header", &self.header)
            .field("nodes", &self.nodes)
            .field("defect", &self.defect)
            .finish_non_exhaustive()
    }
}

impl<'a> Tree<'a> {
    /// Reads the header and walks the structure block once.
    ///
    /// Bytes after the total size are ignored. A total size beyond the input is accepted as long as both
    /// blocks are complete.
    ///
    /// # Errors
    ///
    /// Any [`Error`]. A defect inside the structure block is not an error; see [`Tree::defect`].
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let truncated = Error::Truncated { needed: HEADER_LEN, available: data.len() };
        if be32(data, 0).ok_or(truncated)? != FDT_MAGIC {
            return Err(Error::BadMagic);
        }
        let word = |index: usize| be32(data, index * 4).ok_or(truncated);
        let header = Header {
            total_size: word(1)?,
            structure_offset: word(2)?,
            strings_offset: word(3)?,
            version: word(5)?,
            last_compatible_version: word(6)?,
            strings_size: word(8)?,
            structure_size: word(9)?,
        };
        let (version, last_compatible) = (header.version, header.last_compatible_version);
        if version < VERSION || last_compatible > VERSION {
            return Err(Error::UnsupportedVersion { version, last_compatible });
        }
        // libfdt keeps offsets in an `int`.
        let total = match usize::try_from(header.total_size) {
            Ok(total) if total >= HEADER_LEN && i32::try_from(header.total_size).is_ok() => total,
            _ => return Err(Error::BadTotalSize(header.total_size)),
        };
        if header.structure_offset % 4 != 0 {
            return Err(Error::Misaligned);
        }
        let block = |offset: u32, size: u32, which: Block| {
            let range = usize::try_from(offset).ok().and_then(|start| {
                let end = start.checked_add(usize::try_from(size).ok()?)?;
                (start >= HEADER_LEN && end <= total).then_some((start, end))
            });
            let (start, end) = range.ok_or(Error::BlockOutOfBounds(which))?;
            data.get(start..end)
                .ok_or(Error::Truncated { needed: end, available: data.len() })
        };
        let structure = block(header.structure_offset, header.structure_size, Block::Structure)?;
        let strings = block(header.strings_offset, header.strings_size, Block::Strings)?;

        // Cut the block at a defect, so that every later walk ends there.
        let whole = scan(Blocks { structure, strings });
        let mut root = whole.root.ok_or(Error::NoRootNode)?;
        if let Some(defect) = whole.defect {
            root.blocks.structure = structure.get(..defect.offset).unwrap_or(structure);
        }
        Ok(Self {
            header,
            input_len: data.len(),
            root,
            nodes: whole.nodes,
            defect: whole.defect,
            trailing: whole.trailing,
            unit_addresses: whole.unit_addresses,
            hidden_properties: whole.hidden_properties,
        })
    }

    /// The header.
    #[must_use]
    pub const fn header(&self) -> &Header {
        &self.header
    }

    /// Length of the input the tree was read from.
    #[must_use]
    pub const fn input_len(&self) -> usize {
        self.input_len
    }

    /// The root node.
    #[must_use]
    pub const fn root(&self) -> Node<'a> {
        self.root
    }

    /// Number of nodes that were read, the root included.
    #[must_use]
    pub const fn node_count(&self) -> u32 {
        self.nodes
    }

    /// The first defect. Nodes and properties after it are not visible.
    #[must_use]
    pub const fn defect(&self) -> Option<Defect> {
        self.defect
    }

    /// Bytes of the structure block after its end token.
    #[must_use]
    pub const fn trailing_structure_bytes(&self) -> usize {
        self.trailing
    }

    /// Nodes with `@` in their name, at any depth.
    #[must_use]
    pub const fn unit_addresses(&self) -> Option<Marked<'a>> {
        self.unit_addresses
    }

    /// Properties that come after a subnode of the same node, at any depth. libfdt does not see them, and
    /// neither does [`Node::properties`]. The name is the name of the property.
    #[must_use]
    pub const fn hidden_properties(&self) -> Option<Marked<'a>> {
        self.hidden_properties
    }
}

/// A property that holds one 32-bit number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Number {
    /// The property does not exist.
    Missing,
    /// The property is not four bytes long.
    Malformed,
    /// The number.
    Value(u32),
}

/// A property of a node.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Property<'a> {
    name: Name<'a>,
    name_offset: u32,
    value: &'a [u8],
}

impl core::fmt::Debug for Property<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Property")
            .field("name", &self.name)
            .field("value_len", &self.value.len())
            .finish()
    }
}

impl<'a> Property<'a> {
    /// Name of the property.
    #[must_use]
    pub const fn name(&self) -> Name<'a> {
        self.name
    }

    /// Raw value.
    #[must_use]
    pub const fn value(&self) -> &'a [u8] {
        self.value
    }

    /// Offset in the strings block of the byte after the name and its NUL.
    pub(crate) fn name_end(&self) -> u64 {
        let len = u64::try_from(self.name.as_bytes().len()).unwrap_or(u64::MAX);
        u64::from(self.name_offset).saturating_add(len).saturating_add(1)
    }
}

/// A node of the tree.
#[derive(Clone, Copy)]
pub struct Node<'a> {
    blocks: Blocks<'a>,
    name: Name<'a>,
    /// Offset of the first token after the name.
    body: usize,
}

impl core::fmt::Debug for Node<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Node")
            .field("name", &self.name)
            .field("offset", &self.body)
            .finish()
    }
}

impl<'a> Node<'a> {
    /// Name with unit address. Empty for the root node.
    #[must_use]
    pub const fn name(&self) -> Name<'a> {
        self.name
    }

    /// Direct subnodes in the order of the input, duplicates included.
    #[must_use]
    pub const fn children(&self) -> Children<'a> {
        Children { blocks: self.blocks, offset: self.body, depth: 0, done: false }
    }

    /// Properties in the order of the input, duplicates included, up to the first subnode.
    #[must_use]
    pub const fn properties(&self) -> Properties<'a> {
        Properties { blocks: self.blocks, offset: self.body }
    }

    /// Value of the first property called `name`, as libfdt finds it.
    #[must_use]
    pub fn property(&self, name: &str) -> Option<&'a [u8]> {
        self.properties()
            .find(|property| property.name == *name)
            .map(|property| property.value)
    }

    /// The property as a text.
    #[must_use]
    pub fn text(&self, name: &str) -> Text<'a> {
        Text::from_property(self.property(name))
    }

    /// The property as a list of texts.
    #[must_use]
    pub fn list(&self, name: &str) -> List<'a> {
        List::from_property(self.property(name))
    }

    /// The property as a 32-bit number.
    #[must_use]
    pub fn number(&self, name: &str) -> Number {
        match self.property(name) {
            None => Number::Missing,
            Some(value) => match <[u8; 4]>::try_from(value) {
                Ok(raw) => Number::Value(u32::from_be_bytes(raw)),
                Err(_) => Number::Malformed,
            },
        }
    }

    /// The first subnode that libfdt would return for `name`: an equal name, or, if `name` has no `@`, an
    /// equal name with a unit address.
    #[must_use]
    pub fn child(&self, name: &[u8]) -> Option<Node<'a>> {
        self.children().find(|node| name_matches(node.name.as_bytes(), name))
    }

    /// Work for walking this node with everything in it once. With `values`, reading the values too.
    pub(crate) fn weight(&self, values: bool) -> u64 {
        let mut total = 1u64;
        let mut depth = 0u32;
        let mut offset = self.body;
        while let Ok((token, next)) = self.blocks.token(offset) {
            total = total.saturating_add(1);
            match token {
                Token::BeginNode(name) => {
                    depth = depth.saturating_add(1);
                    total = total.saturating_add(units(name.as_bytes().len()));
                }
                Token::EndNode => {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                }
                Token::Property { value, .. } => {
                    if values {
                        total = total.saturating_add(units(value.len()));
                    }
                }
                Token::Nop => {}
                Token::End => break,
            }
            offset = next;
        }
        total
    }
}

/// Whether libfdt takes a node called `node` when it looks for `wanted`.
pub(crate) fn name_matches(node: &[u8], wanted: &[u8]) -> bool {
    match node.strip_prefix(wanted) {
        Some([]) => true,
        Some([b'@', ..]) => !wanted.contains(&b'@'),
        _ => false,
    }
}

/// Iterator over the direct subnodes of a node.
#[derive(Clone)]
pub struct Children<'a> {
    blocks: Blocks<'a>,
    offset: usize,
    /// Nodes that are open below the parent.
    depth: u32,
    done: bool,
}

impl<'a> Iterator for Children<'a> {
    type Item = Node<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.done {
            let Ok((token, next)) = self.blocks.token(self.offset) else {
                break;
            };
            self.offset = next;
            match token {
                Token::BeginNode(name) => {
                    self.depth = self.depth.saturating_add(1);
                    if self.depth == 1 {
                        return Some(Node { blocks: self.blocks, name, body: next });
                    }
                }
                Token::EndNode => {
                    if self.depth == 0 {
                        break;
                    }
                    self.depth -= 1;
                }
                Token::Property { .. } | Token::Nop => {}
                Token::End => break,
            }
        }
        self.done = true;
        None
    }
}

/// Iterator over the properties of a node that libfdt sees.
#[derive(Clone)]
pub struct Properties<'a> {
    blocks: Blocks<'a>,
    offset: usize,
}

impl<'a> Iterator for Properties<'a> {
    type Item = Property<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            // At the end the offset stays where it is, so the iterator keeps returning `None`.
            let (token, next) = self.blocks.token(self.offset).ok()?;
            match token {
                Token::Property { name_offset, value } => {
                    // `scan` has checked every name that is still visible.
                    let name = self.blocks.property_name(name_offset)?;
                    self.offset = next;
                    return Some(Property { name, name_offset, value });
                }
                Token::Nop => self.offset = next,
                Token::BeginNode(_) | Token::EndNode | Token::End => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// A tree with the given structure words and the strings block `a\0bc\0`.
    fn tree(words: &[u32]) -> Vec<u8> {
        let strings = b"a\0bc\0";
        let structure_size = u32::try_from(words.len() * 4).unwrap();
        let strings_offset = 40 + structure_size;
        let total = strings_offset + 5;
        let header = [
            FDT_MAGIC, total, 40, strings_offset, 40, 17, 16, 0, 5, structure_size,
        ];
        let mut bytes = Vec::new();
        for word in header.iter().chain(words) {
            bytes.extend_from_slice(&word.to_be_bytes());
        }
        bytes.extend_from_slice(strings);
        bytes
    }

    /// `x\0\0\0`, a node name in one word.
    const X: u32 = 0x7800_0000;
    const Y: u32 = 0x7900_0000;

    fn names(node: Node<'_>) -> Vec<Vec<u8>> {
        node.children().map(|child| child.name().as_bytes().to_vec()).collect()
    }

    #[test]
    fn children_skip_nested_nodes_and_keep_duplicates() {
        // / { a; x { x {}; }; y {}; x {}; };
        let bytes = tree(&[
            1, 0, 3, 0, 0, 1, X, 1, X, 2, 2, 1, Y, 2, 4, 1, X, 2, 2, 9,
        ]);
        let tree = Tree::parse(&bytes).unwrap();
        assert_eq!(tree.defect(), None);
        assert_eq!(tree.node_count(), 5);
        assert_eq!(names(tree.root()), [b"x".to_vec(), b"y".to_vec(), b"x".to_vec()]);
        let x = tree.root().child(b"x").unwrap();
        assert_eq!(names(x), [b"x".to_vec()]);
        assert_eq!(tree.root().property("a"), Some(&[][..]));
        assert_eq!(tree.root().property("bc"), None);
    }

    #[test]
    fn the_first_of_two_properties_counts() {
        // / { bc = <7>; bc = <8>; };
        let bytes = tree(&[1, 0, 3, 4, 2, 7, 3, 4, 2, 8, 2, 9]);
        let tree = Tree::parse(&bytes).unwrap();
        assert_eq!(tree.root().number("bc"), Number::Value(7));
        assert_eq!(tree.root().properties().count(), 2);
        assert_eq!(tree.root().properties().next().unwrap().name_end(), 5);
    }

    #[test]
    fn a_property_after_a_subnode_is_hidden() {
        // / { x {}; a; };
        let bytes = tree(&[1, 0, 1, X, 2, 3, 0, 0, 2, 9]);
        let tree = Tree::parse(&bytes).unwrap();
        assert_eq!(tree.root().property("a"), None);
        let hidden = tree.hidden_properties().unwrap();
        assert_eq!((hidden.first, hidden.count), (Name::new(b"a"), 1));
    }

    #[test]
    fn a_property_of_a_new_node_is_not_hidden() {
        // / { x {}; y { a; }; };
        let bytes = tree(&[1, 0, 1, X, 2, 1, Y, 3, 0, 0, 2, 2, 9]);
        assert_eq!(Tree::parse(&bytes).unwrap().hidden_properties(), None);
    }

    #[test]
    fn defects_stop_the_walk() {
        let cases: [(&[u32], DefectKind, usize); 8] = [
            (&[1, 0, 1, X, 2, 5, 2, 9], DefectKind::UnknownToken(5), 20),
            (&[1, 0, 1, X, 2], DefectKind::Truncated, 20),
            (&[1, 0, 1, X, 2, 3, 0, 5, 2, 9], DefectKind::PropertyName, 20),
            (&[1, 0, 1, X, 2, 3, 99, 0, 2, 9], DefectKind::Truncated, 20),
            (&[1, 0, 1, X, 2, 9], DefectKind::UnexpectedEnd, 20),
            (&[1, 0, 1, X, 2, 2, 1, 0, 2, 9], DefectKind::SecondRoot, 24),
            (&[1, 0, 1, X, 2, 2, 2, 9], DefectKind::UnexpectedNodeEnd, 24),
            (&[1, 0, 1, X, 2, 2, 3, 0, 0, 9], DefectKind::PropertyOutsideNode, 24),
        ];
        for (words, kind, offset) in cases {
            let bytes = tree(words);
            let tree = Tree::parse(&bytes).unwrap();
            assert_eq!(tree.defect(), Some(Defect { kind, offset }));
            assert_eq!(names(tree.root()), [b"x".to_vec()]);
        }
    }

    #[test]
    fn a_tree_needs_an_unnamed_root() {
        for words in [&[9][..], &[1, X, 2, 9], &[4, 4], &[]] {
            assert_eq!(Tree::parse(&tree(words)).unwrap_err(), Error::NoRootNode);
        }
    }

    #[test]
    fn bytes_after_the_end_token_are_counted() {
        let bytes = tree(&[1, 0, 2, 9, 1, 0]);
        let tree = Tree::parse(&bytes).unwrap();
        assert_eq!((tree.defect(), tree.trailing_structure_bytes()), (None, 8));
    }

    #[test]
    fn header_fields_are_checked() {
        let good = tree(&[1, 0, 2, 9]); // structure 40..56, strings 56..61
        let with = |word: usize, value: u32| {
            let mut bytes = good.clone();
            bytes[word * 4..word * 4 + 4].copy_from_slice(&value.to_be_bytes());
            Tree::parse(&bytes).map(|_| ())
        };
        assert_eq!(with(1, 61), Ok(()));
        assert_eq!(with(1, 62), Ok(())); // more than supplied, but both blocks are here
        assert_eq!(with(1, 60), Err(Error::BlockOutOfBounds(Block::Strings)));
        assert_eq!(with(1, 39), Err(Error::BadTotalSize(39)));
        assert_eq!(with(1, 0x8000_0000), Err(Error::BadTotalSize(0x8000_0000)));
        assert_eq!(with(2, 42), Err(Error::Misaligned));
        assert_eq!(with(2, 36), Err(Error::BlockOutOfBounds(Block::Structure)));
        assert_eq!(with(9, u32::MAX), Err(Error::BlockOutOfBounds(Block::Structure)));
        assert_eq!(with(0, 0xedfe_0dd0), Err(Error::BadMagic));
        assert_eq!(
            with(5, 16),
            Err(Error::UnsupportedVersion { version: 16, last_compatible: 16 })
        );
        assert_eq!(
            with(6, 18),
            Err(Error::UnsupportedVersion { version: 17, last_compatible: 18 })
        );
    }

    #[test]
    fn a_short_input_is_truncated() {
        let good = tree(&[1, 0, 2, 9]);
        for len in 0..good.len() {
            let needed = match len {
                0..=39 => 40,
                40..=55 => 56,
                _ => 61,
            };
            assert_eq!(
                Tree::parse(&good[..len]).unwrap_err(),
                Error::Truncated { needed, available: len }
            );
        }
    }

    #[test]
    fn unit_addresses_match_only_names_without_one() {
        assert!(name_matches(b"kernel", b"kernel"));
        assert!(name_matches(b"kernel@1", b"kernel"));
        assert!(name_matches(b"kernel@1", b"kernel@1"));
        assert!(!name_matches(b"kernel@1@2", b"kernel@1"));
        assert!(!name_matches(b"kernel-1", b"kernel"));
        assert!(!name_matches(b"kernel", b"kernel@1"));
        assert!(!name_matches(b"kernel", b""));
        assert!(name_matches(b"@1", b""));
    }

    #[test]
    fn weight_covers_only_the_node_itself() {
        // / { x { a; }; y {}; };
        let bytes = tree(&[1, 0, 1, X, 3, 0, 0, 2, 1, Y, 2, 2, 9]);
        let root = Tree::parse(&bytes).unwrap().root();
        // 1 + property + end
        assert_eq!(root.child(b"x").unwrap().weight(false), 3);
        // 1 + (begin, property, end) + (begin, end) + end
        assert_eq!(root.weight(false), 7);
    }
}
