//! Records a few synthetic events, exports them as JSON Lines and as binary
//! frames, then decodes the frames again.
//!
//! Run with `--features hash-chain` to also verify the SHA-256 chain.
//! Experimental: authored, never run.

use embedded_sec_audit_records::json::{self, ExportPolicy};
use embedded_sec_audit_records::{
    binary, EventKind, Field, FieldValue, FullPolicy, Ident, Outcome, Record, RecordLog,
    Sensitivity,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut log: RecordLog<8> = RecordLog::new(FullPolicy::OverwriteOldest);
    let operator = Ident::new("operator-1", Sensitivity::Internal)?;
    let target = Ident::new("02:00:00:00:00:01", Sensitivity::Sensitive)?;

    log.append(Record::new(0, EventKind::STARTUP, Outcome::Info).with_actor(operator))?;
    log.append(
        Record::new(1_000, EventKind::SCOPE_CHECK, Outcome::Denied)
            .with_actor(operator)
            .with_subject(target)
            .with_field(Field::new("reason", FieldValue::text("not_in_scope")?, Sensitivity::Public)?)?,
    )?;
    log.append(
        Record::new(2_000, EventKind::OPERATION_COMPLETED, Outcome::Success)
            .with_actor(operator)
            .with_field(Field::new("bytes_rx", FieldValue::U64(512), Sensitivity::Public)?)?,
    )?;

    let mut text = String::new();
    json::write_json_lines(&mut text, log.iter(), &ExportPolicy::default())?;
    print!("{text}");

    let mut buf = [0u8; 8 * binary::MAX_FRAME_LEN];
    let n = binary::encode_all(log.iter(), &mut buf)?;
    println!("binary export: {n} bytes");
    for frame in binary::frames(&buf[..n]) {
        let record = frame?;
        println!("decoded seq {} kind {:?}", record.seq(), record.kind().name());
    }

    #[cfg(feature = "hash-chain")]
    {
        let verified = embedded_sec_audit_records::chain::verify_chain(log.iter(), &log.chain_anchor())?;
        println!("hash chain verified over {verified} records");
    }
    Ok(())
}
