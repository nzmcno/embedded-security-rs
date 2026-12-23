//! Synthetic core dump images. All addresses, tasks and "memory" are invented.
#![allow(dead_code)]

use embedded_sec_coredump_inspect::{Context, DeviceStage, FlashProtection, Report};

pub const PT_LOAD: u32 = 1;
pub const PT_NOTE: u32 = 4;
pub const EM_XTENSA: u16 = 0x5E;
pub const EM_RISCV: u16 = 0xF3;
pub const CHIP_S3: u16 = 0x0009;
pub const CHIP_C3: u16 = 0x0005;

/// Stands for captured memory. Must never show up in any output.
pub const MARKER: &[u8] = b"SECRET-RAM-BYTES";
pub const PANIC_TEXT: &str = "abort() was called, token=hunter2";
pub const APP_HASH: &str = "0123456789abcdef";

// Two ESP32-S3 tasks.
pub const TASK_A: u32 = 0x3FC9_1000;
/// 16 bytes above the start of the stack segment of task A.
pub const STACK_POINTER_A: u32 = 0x3FC9_5010;
pub const TASK_B: u32 = 0x3FC9_2000;
/// Exactly at the start of the stack segment of task B.
pub const STACK_POINTER_B: u32 = 0x3FC9_8000;

// Indexes into the segment list of `s3_segments`.
pub const SEG_TASK_NOTES: usize = 0;
pub const SEG_TCB_A: usize = 1;
pub const SEG_STACK_A: usize = 2;
pub const SEG_TCB_B: usize = 3;
pub const SEG_STACK_B: usize = 4;
pub const SEG_RTC: usize = 5;
pub const SEG_INFO_NOTES: usize = 6;

// Offsets inside a program header.
pub const PH_TYPE: usize = 0;
pub const PH_OFFSET: usize = 4;
pub const PH_FILE_SIZE: usize = 16;
pub const PH_MEMORY_SIZE: usize = 20;

#[derive(Clone)]
pub struct Seg {
    pub kind: u32,
    pub address: u32,
    pub data: Vec<u8>,
}

/// `len` bytes of marker pattern.
pub fn marker(len: usize) -> Vec<u8> {
    MARKER.iter().copied().cycle().take(len).collect()
}

pub fn load(address: u32, len: usize) -> Seg {
    Seg {
        kind: PT_LOAD,
        address,
        data: marker(len),
    }
}

pub fn note_segment(notes: &[Vec<u8>]) -> Seg {
    Seg {
        kind: PT_NOTE,
        address: 0,
        data: notes.concat(),
    }
}

fn size(n: usize) -> [u8; 4] {
    u32::try_from(n).unwrap().to_le_bytes()
}

fn pad_to(data: &mut Vec<u8>, multiple: usize) {
    data.resize(data.len().next_multiple_of(multiple), 0);
}

/// ELF note: namesz (with one NUL), descsz, type, padded name, padded descriptor.
pub fn note(name: &str, kind: u32, desc: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(size(name.len() + 1));
    out.extend(size(desc.len()));
    out.extend(kind.to_le_bytes());
    out.extend(name.as_bytes());
    out.push(0);
    pad_to(&mut out, 4);
    out.extend(desc);
    pad_to(&mut out, 4);
    out
}

pub fn put_u32(data: &mut [u8], offset: usize, value: u32) {
    data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

/// Xtensa PRSTATUS, 588 bytes: pid at 24, registers from 72, `ar[1]` (a1) at 72 + 256 + 4.
pub fn xtensa_status(handle: u32, stack_pointer: u32) -> Vec<u8> {
    let mut desc = marker(588);
    put_u32(&mut desc, 24, handle);
    put_u32(&mut desc, 332, stack_pointer);
    note("CORE", 1, &desc)
}

/// RISC-V PRSTATUS, 204 bytes: pid at 24, registers from 72, x2 at 72 + 8.
pub fn riscv_status(handle: u32, stack_pointer: u32) -> Vec<u8> {
    let mut desc = marker(204);
    put_u32(&mut desc, 24, handle);
    put_u32(&mut desc, 80, stack_pointer);
    note("CORE", 1, &desc)
}

/// Application info, 72 bytes: version word, hash text in 66 bytes, 2 bytes padding.
pub fn app_info(version_word: u32, hash: &str) -> Vec<u8> {
    let mut desc = vec![0; 72];
    put_u32(&mut desc, 0, version_word);
    desc[4..4 + hash.len()].copy_from_slice(hash.as_bytes());
    note("ESP_CORE_DUMP_INFO", 8266, &desc)
}

/// Xtensa extra info, 152 bytes: task at 0, (232, EXCCAUSE) at 4, (238, EXCVADDR) at 12, 16
/// further register pairs, interrupt flag at 148.
pub fn xtensa_extra_info(handle: u32, cause: u32, in_interrupt: u32) -> Vec<u8> {
    let mut desc = marker(152);
    put_u32(&mut desc, 0, handle);
    put_u32(&mut desc, 4, 232);
    put_u32(&mut desc, 8, cause);
    put_u32(&mut desc, 148, in_interrupt);
    note("ESP_EXTRA_INFO", 677, &desc)
}

pub fn panic_details(text: &[u8]) -> Vec<u8> {
    note("ESP_PANIC_DETAILS", 679, text)
}

pub fn s3_info_notes(format: u16) -> Vec<Vec<u8>> {
    vec![
        app_info(version_word(format, CHIP_S3), APP_HASH),
        xtensa_extra_info(TASK_A, 28, 0),
    ]
}

/// Segments in the order ESP-IDF writes them: task notes, memory per task, one user region,
/// general notes. 1536 bytes of memory: control blocks 2 * 352, stacks 512 + 256, RTC 64.
pub fn s3_segments(format: u16) -> Vec<Seg> {
    vec![
        note_segment(&[
            xtensa_status(TASK_A, STACK_POINTER_A),
            xtensa_status(TASK_B, STACK_POINTER_B),
        ]),
        load(TASK_A, 352),
        load(0x3FC9_5000, 512),
        load(TASK_B, 352),
        load(0x3FC9_8000, 256),
        load(0x600F_E000, 64),
        note_segment(&s3_info_notes(format)),
    ]
}

/// ELF32 little-endian core file: 52-byte header, program headers of 32 bytes, segment data.
pub fn elf(machine: u16, segments: &[Seg]) -> Vec<u8> {
    let mut out = vec![0; 52];
    out[..7].copy_from_slice(&[0x7F, b'E', b'L', b'F', 1, 1, 1]);
    out[16..18].copy_from_slice(&4u16.to_le_bytes()); // e_type = ET_CORE
    out[18..20].copy_from_slice(&machine.to_le_bytes()); // e_machine
    put_u32(&mut out, 20, 1); // e_version
    put_u32(&mut out, 28, 52); // e_phoff
    out[40..42].copy_from_slice(&52u16.to_le_bytes()); // e_ehsize
    out[42..44].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize
    let count = u16::try_from(segments.len()).unwrap();
    out[44..46].copy_from_slice(&count.to_le_bytes()); // e_phnum

    let mut offset = 52 + 32 * segments.len();
    for segment in segments {
        out.extend(segment.kind.to_le_bytes()); // p_type
        out.extend(size(offset)); // p_offset
        out.extend(segment.address.to_le_bytes()); // p_vaddr
        out.extend(segment.address.to_le_bytes()); // p_paddr
        out.extend(size(segment.data.len())); // p_filesz
        out.extend(size(segment.data.len())); // p_memsz
        out.extend(6u32.to_le_bytes()); // p_flags = RW
        out.extend([0; 4]); // p_align
        offset += segment.data.len();
    }
    for segment in segments {
        out.extend(&segment.data);
    }
    out
}

/// Offset of a program header field, relative to the ELF file.
pub fn ph_field(index: usize, field: usize) -> usize {
    52 + 32 * index + field
}

pub fn version_word(format: u16, chip: u16) -> u32 {
    (u32::from(chip) << 16) | u32::from(format)
}

pub fn header_len(format: u16) -> usize {
    match format {
        0x0001 => 16,
        0x0002 | 0x0100 | 0x0101 => 20,
        0x0003 | 0x0102 | 0x0103 => 24,
        0x0104 => 12,
        other => panic!("no header layout for {other:#06x}"),
    }
}

pub fn uses_sha256(format: u16) -> bool {
    matches!(format, 0x0101 | 0x0103 | 0x0104)
}

/// Header, body, zero padding to 32 bytes and checksum, as the flash writer lays them out.
pub fn container(format: u16, chip: u16, body: &[u8]) -> Vec<u8> {
    let mut image = vec![0; header_len(format)];
    image.extend(body);
    pad_to(&mut image, 32);
    seal(image, format, chip)
}

/// Like `container`, but without padding, as the UART writer does it.
pub fn container_unpadded(format: u16, chip: u16, body: &[u8]) -> Vec<u8> {
    let mut image = vec![0; header_len(format)];
    image.extend(body);
    seal(image, format, chip)
}

/// Fill in length and version word, then append the checksum over everything before it.
fn seal(mut image: Vec<u8>, format: u16, chip: u16) -> Vec<u8> {
    let checksum_len = if uses_sha256(format) { 32 } else { 4 };
    let data_len = u32::try_from(image.len() + checksum_len).unwrap();
    put_u32(&mut image, 0, data_len);
    put_u32(&mut image, 4, version_word(format, chip));
    if uses_sha256(format) {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(&image);
        image.extend_from_slice(&digest);
    } else {
        let crc = reference_crc32(&image);
        image.extend(crc.to_le_bytes());
    }
    image
}

/// CRC-32/ISO-HDLC, written independently of `src/crc.rs`: most significant bit first with the
/// normal polynomial, reversing every input byte and the result. `versions.rs` checks it
/// against the published check value.
pub fn reference_crc32(data: &[u8]) -> u32 {
    let mut register = u32::MAX;
    for byte in data {
        register ^= u32::from(byte.reverse_bits()) << 24;
        for _ in 0..8 {
            let carry = register & 0x8000_0000 != 0;
            register <<= 1;
            if carry {
                register ^= 0x04C1_1DB7;
            }
        }
    }
    !register.reverse_bits()
}

/// Intact ESP32-S3 dump in the given ELF format.
pub fn s3_dump(format: u16) -> Vec<u8> {
    container(format, CHIP_S3, &elf(EM_XTENSA, &s3_segments(format)))
}

/// Intact ESP32-S3 dump (format 0x0102, CRC-32) with other segments.
pub fn s3_dump_with(segments: &[Seg]) -> Vec<u8> {
    container(0x0102, CHIP_S3, &elf(EM_XTENSA, segments))
}

/// Development device, encrypted partition: no finding comes from the context.
pub fn quiet_context() -> Context {
    Context::new()
        .with_device_stage(DeviceStage::Development)
        .with_flash_protection(FlashProtection::PartitionEncrypted)
}

pub fn codes(report: &Report) -> Vec<&'static str> {
    assert_eq!(report.findings.dropped(), 0);
    report
        .findings
        .iter()
        .map(|finding| finding.code())
        .collect()
}
