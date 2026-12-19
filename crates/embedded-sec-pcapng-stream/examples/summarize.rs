//! Writes a tiny synthetic pcapng capture into a stack buffer, then reads it
//! back with the slice reader and prints a privacy-preserving summary
//! (block types, lengths, timestamps; never packet bytes).
//!
//! Run later (not executed in the authoring phase):
//! `cargo run --example summarize`

use embedded_sec_pcapng_stream::{writer, Block, Error, SliceReader, TsResolution};

fn build(buf: &mut [u8]) -> Result<usize, Error> {
    // Synthetic Ethernet frame: locally administered addresses
    // 02:00:00:00:00:01 -> 02:00:00:00:00:02, EtherType 0x88B5 (local
    // experimental), 4 payload octets.
    let frame: [u8; 18] = [
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x88, 0xB5, 0xDE, 0xAD, 0xBE,
        0xEF,
    ];
    let mut n = writer::write_section_header(buf)?;
    let rest = buf.get_mut(n..).ok_or(Error::BufferTooSmall { needed: n })?;
    n += writer::write_interface_description(rest, 1, 65_535, Some(TsResolution::NANOSECONDS))?;
    for i in 0..3u64 {
        let rest = buf.get_mut(n..).ok_or(Error::BufferTooSmall { needed: n })?;
        n += writer::write_enhanced_packet(rest, 0, 1_700_000_000_000_000_000 + i * 1_000, 60, &frame)?;
    }
    Ok(n)
}

fn main() -> Result<(), Error> {
    let mut buf = [0u8; 512];
    let len = build(&mut buf)?;
    println!("capture: {len} octets");
    for block in SliceReader::<4>::new(&buf[..len]) {
        match block? {
            Block::SectionHeader(s) => {
                println!("SHB v{}.{} {:?}", s.major_version, s.minor_version, s.endianness);
            }
            Block::InterfaceDescription(i) => {
                println!("IDB #{} link={} snaplen={}", i.interface_id, i.info.link_type, i.info.snap_len);
            }
            Block::EnhancedPacket(p) => {
                println!(
                    "EPB if={} t={}ns captured={} original={}",
                    p.interface_id,
                    p.timestamp_ns()?,
                    p.captured_len,
                    p.original_len
                );
            }
            other => println!("{other:?}"),
        }
    }
    Ok(())
}
