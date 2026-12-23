//! A small reader for flattened device trees of version 16 and 17.
//!
//! It shows nodes and properties in the order of the input, duplicates included, and looks things up by
//! the rules of libfdt, which U-Boot uses and Linux uses early in the boot. It does not allocate or recurse.
//!
//! Adapted from `embedded-sec-fit-image-inspect` of the same repository.

use crate::error::{Block, Error};
use crate::text::{until_nul, Name};

/// Magic number at the start of a flattened device tree.
pub const FDT_MAGIC: u32 = 0xd00d_feed;

/// Longest property name that is read. The Devicetree Specification allows 31 characters.
pub const MAX_PROPERTY_NAME: usize = 255;

/// Bytes of the header up to version 16, and from version 17.
const HEADER_LEN_16: usize = 36;
const HEADER_LEN_17: usize = 40;

const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROPERTY: u32 = 3;
const NOP: u32 = 4;
const END: u32 = 9;

/// Bytes of text that count as one unit of work.
const BYTES_PER_UNIT: usize = 16;

/// Work for reading `len` bytes of text.
fn units(len: usize) -> u64 {
    u64::try_from(len / BYTES_PER_UNIT).unwrap_or(u64::MAX)
}

/// The big-endian `u32` at `offset`, if all four bytes exist.
pub(crate) fn be32(data: &[u8], offset: usize) -> Option<u32> {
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
    /// Size of the structure block. Version 16 does not have this field.
    pub structure_size: Option<u32>,
    /// Offset of the strings block.
    pub strings_offset: u32,
    /// Size of the strings block.
    pub strings_size: u32,
    /// Format version.
    pub version: u32,
    /// Lowest compatible format version.
    pub last_compatible_version: u32,
}

/// The two blocks that every node refers to.
#[derive(Clone, Copy)]
struct Blocks<'a> {
    structure: &'a [u8],
    strings: &'a [u8],
}

/// Reads the header and finds the blocks.
///
/// Without a size field, the structure block is everything up to the total size. libfdt reads property
/// names of such a tree up to the total size as well.
fn read_header(data: &[u8]) -> Result<(Header, Blocks<'_>), Error> {
    let available = data.len();
    let truncated = |needed: usize| Error::Truncated { needed, available };
    if be32(data, 0).ok_or(truncated(HEADER_LEN_16))? != FDT_MAGIC {
        return Err(Error::BadMagic);
    }
    let word = |index: usize| be32(data, index * 4).ok_or(truncated(HEADER_LEN_16));
    let (version, last_compatible) = (word(5)?, word(6)?);
    let strings_size = word(8)?;
    if version < 16 || last_compatible > 17 || version < last_compatible {
        return Err(Error::UnsupportedVersion { version, last_compatible });
    }
    let (header_len, structure_size) = if version >= 17 {
        let size = be32(data, HEADER_LEN_16).ok_or(truncated(HEADER_LEN_17))?;
        (HEADER_LEN_17, Some(size))
    } else {
        (HEADER_LEN_16, None)
    };
    let header = Header {
        total_size: word(1)?,
        structure_offset: word(2)?,
        structure_size,
        strings_offset: word(3)?,
        strings_size,
        version,
        last_compatible_version: last_compatible,
    };

    // libfdt keeps offsets in an `int`.
    let total = match usize::try_from(header.total_size) {
        Ok(total) if total >= header_len && i32::try_from(header.total_size).is_ok() => total,
        _ => return Err(Error::BadTotalSize(header.total_size)),
    };
    if header.structure_offset % 4 != 0 {
        return Err(Error::Misaligned);
    }
    // The block from `offset` with `size` bytes, or up to the total size.
    let block = |offset: u32, size: Option<u32>, which: Block| {
        let range = usize::try_from(offset).ok().and_then(|start| {
            let end = match size {
                Some(size) => start.checked_add(usize::try_from(size).ok()?)?,
                None => total,
            };
            (start >= header_len && start <= end && end <= total).then_some((start, end))
        });
        let (start, end) = range.ok_or(Error::BlockOutOfBounds(which))?;
        let end = if size.is_none() { end.min(available) } else { end };
        data.get(start..end).ok_or(truncated(end.max(start)))
    };
    let structure = block(header.structure_offset, structure_size, Block::Structure)?;
    let mut strings = block(header.strings_offset, Some(strings_size), Block::Strings)?;
    if version < 17 {
        strings = block(header.strings_offset, None, Block::Strings)?;
    }
    Ok((header, Blocks { structure, strings }))
}

/// Total size of the tree at the start of `data`, if there is a header that this crate can use. The blocks
/// can reach beyond the input.
pub(crate) fn plausible_size(data: &[u8]) -> Option<usize> {
    match read_header(data) {
        Ok(_) => {}
        Err(Error::Truncated { .. }) if data.len() >= HEADER_LEN_17 => {}
        Err(_) => return None,
    }
    usize::try_from(be32(data, 4)?).ok()
}

/// What is wrong with a structure block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DefectKind {
    /// The block ends inside a token, or without an end token.
    Truncated,
    /// A token with an unknown number.
    UnknownToken,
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
            _ => Err(DefectKind::UnknownToken),
        }
    }

    fn strings_from(&self, offset: u32) -> Option<&'a [u8]> {
        self.strings.get(usize::try_from(offset).ok()?..)
    }

    /// The property name at `offset` in the strings block.
    fn property_name(&self, offset: u32) -> Option<Name<'a>> {
        let rest = self.strings_from(offset)?;
        let window = rest.get(..=MAX_PROPERTY_NAME).unwrap_or(rest);
        until_nul(window).map(Name::new)
    }

    /// Whether the property name at `offset` is `wanted`. Reads no more than `wanted` needs.
    fn is_named(&self, offset: u32, wanted: &str) -> bool {
        self.strings_from(offset)
            .and_then(|rest| rest.strip_prefix(wanted.as_bytes()))
            .is_some_and(|rest| rest.first() == Some(&0))
    }
}

/// Everything the first pass over the structure block learns.
struct Scan<'a> {
    defect: Option<Defect>,
    root: Option<Node<'a>>,
    /// Offset after the end token, or of the defect.
    end: usize,
    nodes: u32,
    tokens: u64,
    hidden_properties: u32,
}

fn scan(blocks: Blocks<'_>) -> Scan<'_> {
    let mut result = Scan {
        defect: None,
        root: None,
        end: 0,
        nodes: 0,
        tokens: 0,
        hidden_properties: 0,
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
        result.tokens = result.tokens.saturating_add(1);
        match token {
            Token::BeginNode(name) => {
                if depth == 0 {
                    if result.root.is_some() {
                        break Some(DefectKind::SecondRoot);
                    }
                    if !name.as_bytes().is_empty() {
                        break Some(DefectKind::RootName);
                    }
                    result.root = Some(Node { blocks, name, start: offset, body: next });
                }
                result.tokens = result.tokens.saturating_add(units(name.as_bytes().len()));
                result.nodes = result.nodes.saturating_add(1);
                depth = depth.saturating_add(1);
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
                if blocks.property_name(name_offset).is_none() {
                    break Some(DefectKind::PropertyName);
                }
                if after_subnode {
                    result.hidden_properties = result.hidden_properties.saturating_add(1);
                }
            }
            Token::Nop => {}
            Token::End => {
                if depth != 0 || result.root.is_none() {
                    break Some(DefectKind::UnexpectedEnd);
                }
                result.end = next;
                break None;
            }
        }
        offset = next;
    };
    if let Some(kind) = defect {
        result.defect = Some(Defect { kind, offset });
        result.end = offset;
    }
    result
}

/// A flattened device tree with a readable header.
#[derive(Clone, Copy)]
pub struct Tree<'a> {
    header: Header,
    input_len: usize,
    root: Node<'a>,
    nodes: u32,
    tokens: u64,
    defect: Option<Defect>,
    trailing: usize,
    hidden_properties: u32,
    blocks_overlap: bool,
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
    pub(crate) fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let (header, blocks) = read_header(data)?;
        let whole = scan(blocks);
        let mut root = whole.root.ok_or(Error::NoRootNode)?;
        // Cut the block at a defect, so that every later walk ends there.
        if let Some(defect) = whole.defect {
            root.blocks.structure =
                blocks.structure.get(..defect.offset).unwrap_or(blocks.structure);
        }
        let used = u32::try_from(whole.end).unwrap_or(u32::MAX);
        let trailing = match header.structure_size {
            Some(_) if whole.defect.is_none() => {
                blocks.structure.len().saturating_sub(whole.end)
            }
            _ => 0,
        };
        let blocks_overlap = overlap(
            (header.structure_offset, header.structure_size.unwrap_or(used)),
            (header.strings_offset, header.strings_size),
        );
        Ok(Self {
            header,
            input_len: data.len(),
            root,
            nodes: whole.nodes,
            tokens: whole.tokens,
            defect: whole.defect,
            trailing,
            hidden_properties: whole.hidden_properties,
            blocks_overlap,
        })
    }

    /// The header.
    #[must_use]
    pub const fn header(&self) -> &Header {
        &self.header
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

    /// Whether the header states a larger size than the supplied bytes have.
    pub(crate) fn input_is_short(&self) -> bool {
        usize::try_from(self.header.total_size).map_or(true, |total| total > self.input_len)
    }

    /// Bytes of the structure block after its end token. Zero for version 16, where nobody can tell.
    pub(crate) const fn trailing_bytes(&self) -> usize {
        self.trailing
    }

    /// Number of properties that come after a subnode of the same node. libfdt does not see them, and
    /// neither does [`Node::properties`].
    pub(crate) const fn hidden_properties(&self) -> u32 {
        self.hidden_properties
    }

    /// Whether the structure block and the strings block share bytes.
    pub(crate) const fn blocks_overlap(&self) -> bool {
        self.blocks_overlap
    }

    /// Work for walking the whole tree once and reading every value.
    pub(crate) fn weight(&self) -> u64 {
        self.tokens.saturating_add(units(self.root.blocks.structure.len()))
    }

    /// Every node with its end, in the order of the input.
    pub(crate) const fn walk(&self) -> Walk<'a> {
        Walk { blocks: self.root.blocks, offset: self.root.start }
    }
}

/// Whether two ranges, given as offset and length, share a byte.
fn overlap(a: (u32, u32), b: (u32, u32)) -> bool {
    let end = |range: (u32, u32)| u64::from(range.0) + u64::from(range.1);
    a.1 > 0 && b.1 > 0 && u64::from(a.0) < end(b) && u64::from(b.0) < end(a)
}

/// A property of a node.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Property<'a> {
    name: Name<'a>,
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

    /// Raw value. It can be a secret or a seed; do not print it without a look at the name.
    #[must_use]
    pub const fn value(&self) -> &'a [u8] {
        self.value
    }
}

/// A node of the tree.
#[derive(Clone, Copy)]
pub struct Node<'a> {
    blocks: Blocks<'a>,
    name: Name<'a>,
    /// Offset of the token that begins the node.
    start: usize,
    /// Offset of the first token after the name.
    body: usize,
}

impl core::fmt::Debug for Node<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Node")
            .field("name", &self.name)
            .field("offset", &self.start)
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
        Properties { raw: self.raw_properties() }
    }

    /// Value of the first property called `name`, as libfdt finds it.
    #[must_use]
    pub fn property(&self, name: &str) -> Option<&'a [u8]> {
        self.raw_properties()
            .find(|(offset, _)| self.blocks.is_named(*offset, name))
            .map(|(_, value)| value)
    }

    /// The first subnode that libfdt would return for `name`: an equal name, or, if `name` has no `@`, an
    /// equal name with a unit address.
    #[must_use]
    pub fn child(&self, name: &str) -> Option<Node<'a>> {
        self.children()
            .find(|node| name_matches(node.name.as_bytes(), name.as_bytes()))
    }

    /// Values of all properties called `name`.
    pub(crate) fn values(&self, name: &'static str) -> impl Iterator<Item = &'a [u8]> + 'a {
        let blocks = self.blocks;
        self.raw_properties()
            .filter(move |(offset, _)| blocks.is_named(*offset, name))
            .map(|(_, value)| value)
    }

    const fn raw_properties(&self) -> RawProperties<'a> {
        RawProperties { blocks: self.blocks, offset: self.body }
    }

    /// The structure block and the offset of this node in it.
    pub(crate) const fn location(&self) -> (&'a [u8], usize) {
        (self.blocks.structure, self.start)
    }

    /// Work for walking this node with everything in it once and reading every value.
    pub(crate) fn weight(&self) -> u64 {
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
                    total = total.saturating_add(units(value.len()));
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

/// The name of the node whose first token is at `offset` of a structure block.
pub(crate) fn node_name_at(structure: &[u8], offset: usize) -> Option<Name<'_>> {
    structure
        .get(offset.checked_add(4)?..)
        .and_then(until_nul)
        .map(Name::new)
}

/// A step of a walk through the whole tree.
pub(crate) enum Step<'a> {
    /// A node begins.
    Open(Node<'a>),
    /// The node that began last and is still open ends.
    Close,
}

/// Iterator over all nodes, depth first.
pub(crate) struct Walk<'a> {
    blocks: Blocks<'a>,
    offset: usize,
}

impl<'a> Iterator for Walk<'a> {
    type Item = Step<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            // At the end the offset stays where it is, so the iterator keeps returning `None`.
            let start = self.offset;
            let (token, next) = self.blocks.token(start).ok()?;
            match token {
                Token::BeginNode(name) => {
                    self.offset = next;
                    let blocks = self.blocks;
                    return Some(Step::Open(Node { blocks, name, start, body: next }));
                }
                Token::EndNode => {
                    self.offset = next;
                    return Some(Step::Close);
                }
                Token::Property { .. } | Token::Nop => self.offset = next,
                Token::End => return None,
            }
        }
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
            let start = self.offset;
            let Ok((token, next)) = self.blocks.token(start) else {
                break;
            };
            self.offset = next;
            match token {
                Token::BeginNode(name) => {
                    self.depth = self.depth.saturating_add(1);
                    if self.depth == 1 {
                        return Some(Node { blocks: self.blocks, name, start, body: next });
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

/// Offset of the name and value of each property that libfdt sees.
#[derive(Clone)]
struct RawProperties<'a> {
    blocks: Blocks<'a>,
    offset: usize,
}

impl<'a> Iterator for RawProperties<'a> {
    type Item = (u32, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            // At the end the offset stays where it is, so the iterator keeps returning `None`.
            let (token, next) = self.blocks.token(self.offset).ok()?;
            match token {
                Token::Property { name_offset, value } => {
                    self.offset = next;
                    return Some((name_offset, value));
                }
                Token::Nop => self.offset = next,
                Token::BeginNode(_) | Token::EndNode | Token::End => return None,
            }
        }
    }
}

/// Iterator over the properties of a node that libfdt sees.
#[derive(Clone)]
pub struct Properties<'a> {
    raw: RawProperties<'a>,
}

impl<'a> Iterator for Properties<'a> {
    type Item = Property<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let (offset, value) = self.raw.next()?;
        // `scan` has checked every name that is still visible.
        let name = self.raw.blocks.property_name(offset)?;
        Some(Property { name, value })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// A version 17 tree with the given structure words and the strings block `a\0bc\0`.
    fn tree(words: &[u32]) -> Vec<u8> {
        let structure_size = u32::try_from(words.len() * 4).unwrap();
        let strings_offset = 40 + structure_size;
        let header = [
            FDT_MAGIC,
            strings_offset + 5,
            40,
            strings_offset,
            40,
            17,
            16,
            0,
            5,
            structure_size,
        ];
        let mut bytes = Vec::new();
        for word in header.iter().chain(words) {
            bytes.extend_from_slice(&word.to_be_bytes());
        }
        bytes.extend_from_slice(b"a\0bc\0");
        bytes
    }

    fn with_word(bytes: &[u8], index: usize, value: u32) -> Vec<u8> {
        let mut bytes = bytes.to_vec();
        bytes[index * 4..index * 4 + 4].copy_from_slice(&value.to_be_bytes());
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
        let bytes = tree(&[1, 0, 3, 0, 0, 1, X, 1, X, 2, 2, 1, Y, 2, 4, 1, X, 2, 2, 9]);
        let tree = Tree::parse(&bytes).unwrap();
        assert_eq!(tree.defect(), None);
        assert_eq!(tree.node_count(), 5);
        assert_eq!(names(tree.root()), [b"x".to_vec(), b"y".to_vec(), b"x".to_vec()]);
        assert_eq!(names(tree.root().child("x").unwrap()), [b"x".to_vec()]);
        assert_eq!(tree.root().property("a"), Some(&[][..]));
        assert_eq!(tree.root().property("bc"), None);
    }

    #[test]
    fn the_first_of_two_properties_counts() {
        // / { bc = <7>; bc = <8>; };
        let bytes = tree(&[1, 0, 3, 4, 2, 7, 3, 4, 2, 8, 2, 9]);
        let root = Tree::parse(&bytes).unwrap().root();
        assert_eq!(root.property("bc"), Some(&[0, 0, 0, 7][..]));
        assert_eq!(root.property("b"), None);
        assert_eq!(root.values("bc").count(), 2);
        assert_eq!(root.properties().count(), 2);
        assert_eq!(root.properties().next().unwrap().name().as_bytes(), b"bc");
    }

    #[test]
    fn a_name_can_be_the_end_of_another() {
        // The name at offset 3 is `c`, the second half of `bc`. dtc writes such names.
        let bytes = tree(&[1, 0, 3, 0, 3, 2, 9]);
        let root = Tree::parse(&bytes).unwrap().root();
        assert!(root.property("c").is_some());
        assert!(root.property("bc").is_none());
    }

    #[test]
    fn a_property_after_a_subnode_is_hidden() {
        // / { x {}; a; };
        let bytes = tree(&[1, 0, 1, X, 2, 3, 0, 0, 2, 9]);
        let tree_ = Tree::parse(&bytes).unwrap();
        assert_eq!(tree_.root().property("a"), None);
        assert_eq!(tree_.hidden_properties(), 1);
        // / { x {}; y { a; }; };
        let bytes = tree(&[1, 0, 1, X, 2, 1, Y, 3, 0, 0, 2, 2, 9]);
        assert_eq!(Tree::parse(&bytes).unwrap().hidden_properties(), 0);
    }

    #[test]
    fn defects_stop_every_walk() {
        let cases: [(&[u32], DefectKind, usize); 8] = [
            (&[1, 0, 1, X, 2, 5, 2, 9], DefectKind::UnknownToken, 20),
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
            let opened = tree.walk().filter(|step| matches!(step, Step::Open(_))).count();
            assert_eq!(opened, 2);
        }
    }

    #[test]
    fn a_tree_needs_an_unnamed_root() {
        for words in [&[9][..], &[1, X, 2, 9], &[4, 4], &[]] {
            assert_eq!(Tree::parse(&tree(words)).unwrap_err(), Error::NoRootNode);
        }
    }

    #[test]
    fn a_walk_opens_and_closes_every_node() {
        // NOP before the root; / { x { y {}; }; };
        let bytes = tree(&[4, 1, 0, 1, X, 1, Y, 2, 2, 2, 9]);
        let tree = Tree::parse(&bytes).unwrap();
        let (mut depth, mut deepest) = (0, 0);
        for step in tree.walk() {
            match step {
                Step::Open(node) => {
                    depth += 1;
                    deepest = deepest.max(depth);
                    let (structure, start) = node.location();
                    assert_eq!(node_name_at(structure, start), Some(node.name()));
                }
                Step::Close => depth -= 1,
            }
        }
        assert_eq!((depth, deepest), (0, 3));
    }

    #[test]
    fn bytes_after_the_end_token_are_counted() {
        let bytes = tree(&[1, 0, 2, 9, 1, 0]);
        let tree = Tree::parse(&bytes).unwrap();
        assert_eq!((tree.defect(), tree.trailing_bytes()), (None, 8));
    }

    #[test]
    fn header_fields_are_checked() {
        let good = tree(&[1, 0, 2, 9]); // structure 40..56, strings 56..61
        let with = |word: usize, value: u32| {
            Tree::parse(&with_word(&good, word, value)).map(|_| ())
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
        for (word, version, last_compatible) in [(5, 15, 16), (5, 3, 16), (6, 17, 18)] {
            let value = if word == 5 { version } else { last_compatible };
            assert_eq!(
                with(word, value),
                Err(Error::UnsupportedVersion { version, last_compatible })
            );
        }
    }

    #[test]
    fn a_short_input_is_truncated() {
        let good = tree(&[1, 0, 2, 9]);
        for len in 0..good.len() {
            let needed = match len {
                0..=35 => 36,
                36..=39 => 40,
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
    fn version_16_has_no_structure_size() {
        // The last header word is not part of a version 16 header and is not read.
        let bytes = with_word(&tree(&[1, 0, 3, 0, 2, 2, 9]), 5, 16);
        let bytes = with_word(&bytes, 9, u32::MAX);
        let parsed = Tree::parse(&bytes).unwrap();
        assert_eq!(parsed.header().structure_size, None);
        assert_eq!(parsed.defect(), None);
        assert_eq!(parsed.trailing_bytes(), 0);
        assert!(!parsed.blocks_overlap());
        assert!(parsed.root().property("bc").is_some());
        // libfdt does not look at the size of the strings block here.
        let bytes = with_word(&bytes, 8, 0);
        assert!(Tree::parse(&bytes).unwrap().root().property("bc").is_some());
        // In version 17 the same is a defect.
        let bytes = with_word(&tree(&[1, 0, 3, 0, 2, 2, 9]), 8, 0);
        let defect = Tree::parse(&bytes).unwrap().defect().unwrap();
        assert_eq!(defect.kind, DefectKind::PropertyName);
    }

    #[test]
    fn overlapping_blocks_are_seen() {
        let good = tree(&[1, 0, 2, 9]);
        assert!(!Tree::parse(&good).unwrap().blocks_overlap());
        let moved = with_word(&good, 3, 52);
        assert!(Tree::parse(&moved).unwrap().blocks_overlap());
        // The same for version 16, where the used part of the structure block counts.
        let moved = with_word(&moved, 5, 16);
        assert!(Tree::parse(&moved).unwrap().blocks_overlap());
        assert!(!overlap((40, 16), (50, 0)));
        assert!(!overlap((40, 16), (56, 5)));
        assert!(overlap((40, u32::MAX), (u32::MAX, 5)));
    }

    #[test]
    fn unit_addresses_match_only_names_without_one() {
        assert!(name_matches(b"signature", b"signature"));
        assert!(name_matches(b"signature@1", b"signature"));
        assert!(name_matches(b"signature@1", b"signature@1"));
        assert!(!name_matches(b"signature@1@2", b"signature@1"));
        assert!(!name_matches(b"signature-1", b"signature"));
        assert!(!name_matches(b"signature", b"signature@1"));
        assert!(!name_matches(b"signature", b""));
    }

    #[test]
    fn weight_covers_only_the_node_itself() {
        // / { x { a; }; y {}; };
        let bytes = tree(&[1, 0, 1, X, 3, 0, 0, 2, 1, Y, 2, 2, 9]);
        let tree = Tree::parse(&bytes).unwrap();
        // 1 + property + end
        assert_eq!(tree.root().child("x").unwrap().weight(), 3);
        // 1 + (begin, property, end) + (begin, end) + end
        assert_eq!(tree.root().weight(), 7);
        // the end token as well, and 52 bytes
        assert_eq!(tree.weight(), 8 + 3);
    }

    #[test]
    fn weight_counts_long_values() {
        // / { a = 32 bytes; };
        let bytes = tree(&[1, 0, 3, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 9]);
        let root = Tree::parse(&bytes).unwrap().root();
        // 1 + property + 32 / 16 + end
        assert_eq!(root.weight(), 5);
    }
}
