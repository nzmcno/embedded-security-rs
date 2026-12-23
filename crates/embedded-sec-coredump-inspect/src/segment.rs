//! Segments of the core file: place, size and purpose, never contents.

use core::fmt;

use crate::bytes::saturating_u32;
use crate::chip::ChipId;
use crate::context::Context;
use crate::elf::{CoreFile, ProgramHeader, ProgramHeaders, PT_LOAD, PT_NOTE};
use crate::image::Image;
use crate::memory::MemoryKind;
use crate::note::{NoteFacts, Task, TaskTable};

/// Largest segment accepted as a control block. Real ones have a few hundred bytes; a larger
/// segment that starts at one holds more than the control block.
const MAX_CONTROL_BLOCK: u32 = 4096;
/// `COREDUMP_MAX_TASK_STACK_SIZE` in `esp_core_dump_types.h`, line 58.
const MAX_STACK: u32 = 64 * 1024;
/// ESP-IDF saves a stack from its saved register frame upwards. After an interrupt or exception
/// the stack pointer lies one register frame (below 512 bytes) above the start; for an Xtensa
/// task that yielded, 32 bytes plus the frame of the calling function. The value leaves room for
/// that but is an assumption. A segment that starts further below holds something else too,
/// for example a whole `.bss` section.
const MAX_FRAME: u32 = 1024;

/// Program header type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SegmentKind {
    /// `PT_LOAD`: captured memory.
    Load,
    /// `PT_NOTE`: registers and general information.
    Note,
    /// Any other type. ESP-IDF writes none.
    Other(u32),
}

/// What a memory segment holds, derived from the task notes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SegmentRole {
    /// Starts at the handle of a listed task.
    TaskControlBlock,
    /// Starts at most 1 KiB below the stack pointer of a listed task and contains it.
    TaskStack,
    /// Address range that ESP-IDF uses for a constant frame instead of a damaged stack.
    PlaceholderStack,
    /// Not recognisable: `.data`, `.bss`, heap, user-defined regions, or memory of a task beyond
    /// [`crate::MAX_TASKS`]. Also every segment that is not `Load`.
    ///
    /// Some task stacks end up here too, because no stack pointer leads to them: after a crash
    /// in an interrupt, the stack of the interrupted task (its note then describes the
    /// interrupt stack), and on RISC-V the stack of a task that never ran.
    Other,
}

impl SegmentRole {
    pub(crate) fn of(header: &ProgramHeader, tasks: &[Task], core: &CoreFile<'_>) -> Self {
        if header.kind != PT_LOAD {
            return Self::Other;
        }
        let is_placeholder = core.architecture().is_some_and(|architecture| {
            architecture.is_placeholder(header.address, header.address_end())
        });
        if is_placeholder {
            return Self::PlaceholderStack;
        }
        let is_control_block = header.file_size <= MAX_CONTROL_BLOCK
            && tasks.iter().any(|task| task.handle == header.address);
        if is_control_block {
            return Self::TaskControlBlock;
        }
        let is_stack = header.file_size <= MAX_STACK
            && tasks
                .iter()
                .filter_map(|task| task.stack_pointer)
                .any(|sp| header.contains(sp) && sp - header.address <= MAX_FRAME);
        if is_stack {
            return Self::TaskStack;
        }
        Self::Other
    }
}

/// One program header with its interpretation. Values come from the image and are untrusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Segment {
    /// Position in the program header table.
    pub index: u32,
    /// Type.
    pub kind: SegmentKind,
    /// Offset of the data from the start of the ELF file, not of the image.
    pub file_offset: u32,
    /// Address the data was read from. 0 for notes. For a task stack this is where ESP-IDF saved
    /// the registers, so it lies close to the stack pointer.
    pub address: u32,
    /// Stated size in the file.
    pub file_size: u32,
    /// Stated size in memory. ESP-IDF writes the same value as `file_size`.
    pub memory_size: u32,
    /// Bytes of the segment that the supplied image contains.
    pub available: u32,
    /// Memory the address range belongs to.
    pub memory: MemoryKind,
    /// What the segment holds.
    pub role: SegmentRole,
}

/// Iterator over the segments of a dump, see [`segments`].
#[derive(Clone)]
pub struct Segments<'a> {
    core: CoreFile<'a>,
    headers: ProgramHeaders<'a>,
    chip: Option<ChipId>,
    tasks: TaskTable,
    next: u32,
}

impl Iterator for Segments<'_> {
    type Item = Segment;

    fn next(&mut self) -> Option<Segment> {
        let header = self.headers.next()?;
        let index = self.next;
        self.next = index.saturating_add(1);
        let memory = if header.kind == PT_LOAD {
            MemoryKind::classify(self.chip, header.address, header.file_size)
        } else {
            MemoryKind::Unknown
        };
        Some(Segment {
            index,
            kind: match header.kind {
                PT_LOAD => SegmentKind::Load,
                PT_NOTE => SegmentKind::Note,
                other => SegmentKind::Other(other),
            },
            file_offset: header.offset,
            address: header.address,
            file_size: header.file_size,
            memory_size: header.memory_size,
            available: saturating_u32(self.core.segment_data(&header).len()),
            memory,
            role: SegmentRole::of(&header, self.tasks.as_slice(), &self.core),
        })
    }
}

impl core::iter::FusedIterator for Segments<'_> {}

impl fmt::Debug for Segments<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Segments")
            .field("next", &self.next)
            .finish_non_exhaustive()
    }
}

/// List the segments of a dump: up to [`crate::MAX_PROGRAM_HEADERS`], with addresses and
/// sizes but without contents.
///
/// `None` if the image has no usable ELF part. That does not mean that it discloses nothing;
/// see [`crate::Report::may_disclose`].
#[must_use]
pub fn segments<'a>(image: &'a [u8], context: &Context) -> Option<Segments<'a>> {
    let image = Image::open(image, context).ok()?;
    let core = image.core_file()?;
    Some(Segments {
        core,
        headers: core.program_headers(),
        chip: image.chip(),
        tasks: NoteFacts::collect(core).tasks,
        next: 0,
    })
}
