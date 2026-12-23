# Design

## Problem

Say, offline and without trusting the file, what a U-Boot FIT image contains, which parts are signed, what a
signature leaves out, and whether U-Boot would insist on it.

## Non-goals

No signature verification, no hash calculation, no extraction or decryption, no writing of FIT images, no
matching of `compatible`, no legacy uImage.

## Evidence of gap (links, date checked)

Checked 2026-12-23 through the crates.io API and in crate sources. Negative search results are not proof of
absence. The full tables are in `../../specifications/fit-image-inspect.md`.

- `fitimage` 0.1.7 (https://crates.io/crates/fitimage) creates FIT images. Nothing was found that inspects them.
- `dtoolkit` 0.6.0 (https://crates.io/crates/dtoolkit): the best device tree parser found, needs Rust 1.88, rejects a
  damaged tree as a whole.
- `fdt-raw` 0.3.0 ends silently at a defect. `fdt-rs` 0.4.5 and `hermit-dtb` 0.1.1 have `unsafe` constructors.
  `dtb-walker` 0.2.0-alpha.3 recurses without a limit and panics.
- `flat_device_tree`, `fdt` and `fdt-parser` are MPL-2.0.

## Public API

- `inspect(fit, control, &Policy) -> Result<Report, Error>`.
- `Report::{summary, findings, finding, highest_severity, is_complete, fit, control, control_error}`.
- `Fit::{parse, tree, images, image, image_data, configurations, default_name, default_configuration}` with `Image`,
  `HashNode`, `Configuration`, `ReferenceProperty`, `Signature`.
- `ControlTree::{parse, tree, keys, required_mode}` with `Key`.
- `Tree`, `Node`, `Property` for everything else.

## Modules

| Module | Content |
|---|---|
| `tree` | Header, one linear check of the structure block, lazy iterators, libfdt lookup |
| `text` | Escaped names, texts up to the first NUL, string lists |
| `algorithm` | Names of hashes and signature algorithms |
| `fit`, `control` | Typed views on the nodes |
| `finding` | Table of kinds, places, one slot per kind |
| `inspect` | The checks and the work budget |

## Invariants

- No panic, `unsafe`, recursion or allocation on any input.
- `Tree::parse` walks the structure block once. At the first defect the block is cut, so later walks end there too.
- Every token moves the offset forward, so each walk ends.
- A walk per image, per reference, per signature or per pair of nodes is paid for before it starts. That includes
  finding `hashed-nodes` among the properties of a signature node.
- `None` and `Unknown` mean "cannot tell": `List::contains`, `Signature::lists_node`, `Key::is_complete`,
  `ImageData::inside_input`, `Enforcement::Unknown`.
- `Summary::enforcement` is `Unknown` for a damaged control tree, even if a required key was read.

## Resource limits (estimates, 64-bit / 32-bit)

| Part of `Report` | Bytes |
|---|---|
| 61 findings of 80 / 44 bytes | 4880 / 2684 |
| `Fit` | about 280 / 160 |
| `ControlTree` | about 224 / 132 |
| `Summary` | about 40 / 28 |
| Sum | about 5424 / 3004, that is 5.3 / 2.9 KiB (rounded) |

The layout was estimated by hand; the compiler may choose another one.

Example for the budget: 2000 empty sibling nodes cost about 2000 x 4000 = 8,000,000 units, more than the default.
For n images and n signed configurations with two references each, the estimate is 155 x n x n units and some hundred
for each configuration: about 400,000 for n = 50, and the default is used up near n = 160. An image was counted as 11 units, a configuration as 35 without and 65
with its values.

## Error model

`Error` only if the FIT has no readable header, blocks or root node. Every later defect is a finding. A control
tree that cannot be read is a finding, because the result for the FIT is still useful.

## Dependencies and features

None. Dev: `proptest` 1. Fuzz: `libfuzzer-sys` 0.4 in a separate crate.

## Decisions

- **Own walker.** The findings depend on what libfdt sees: first match, unit addresses, hidden properties. A parser
  that cleans the tree up, or refuses it, cannot show that.
- **One finding per kind** with a count and the first place. The output has a fixed size, and a file with thousands of
  small defects cannot push out an important one. The lazy types give the details.
- **Coverage is judged by `hashed-nodes`** although the list is not protected. It is the only record of what the signer
  did. The README says that a complete list proves nothing.
- **Unknown configuration properties** count as references if they lead to at least one image, because the FIT
  specification treats every property like that. Otherwise they are `FITI-029`.
- **The strongest hash of an image counts**, because U-Boot checks all of them. Ignored and unusable hashes do not count.
- **An image without a hash is High even if nothing is signed**, because then not even a transfer error is noticed.

## Threat model

Both inputs are attacker-controlled. Considered: offsets and lengths outside the blocks, missing terminators,
unknown tokens, deep nesting, duplicates, unit addresses, properties after subnodes, long lists (budget), control
characters in names (escaped), contradictory data properties. Not covered: a FIT that was changed after signing,
because nothing is verified.

## Open questions

- Should the root properties that the FIT specification requires (`description`, `timestamp`) be checked?
- Should keys with `required = "image"` be compared with the image signatures?
- Should the overlay configurations in `default` (after `#`) be resolved?
- Verification of signatures with RustCrypto crates would be a separate optional feature or crate.
