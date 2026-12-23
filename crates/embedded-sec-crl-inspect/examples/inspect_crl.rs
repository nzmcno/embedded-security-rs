//! Host example: summarises a DER CRL file and optionally looks up a serial.
//!
//! Usage: `inspect_crl <crl.der> <unix-now> [serial-hex]`
//!
//! The signature is NOT verified, so a serial that is not found is always
//! reported as inconclusive.

use std::process::ExitCode;

use embedded_sec_crl_inspect::{assess, parse_crl, AssessPolicy, Integer, Lookup, LookupQuery};

fn parse_hex(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || !text.is_ascii() || text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(path), Some(now)) = (args.first(), args.get(1).and_then(|n| n.parse::<i64>().ok()))
    else {
        eprintln!("usage: inspect_crl <crl.der> <unix-now> [serial-hex]");
        return ExitCode::from(2);
    };
    let der = match std::fs::read(path) {
        Ok(der) => der,
        Err(error) => {
            eprintln!("cannot read {path}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let crl = match parse_crl(&der) {
        Ok(crl) => crl,
        Err(error) => {
            eprintln!("not a valid CRL: {error}");
            return ExitCode::FAILURE;
        }
    };

    println!("version:     {:?}", crl.version());
    println!("algorithm:   {}", crl.signature_algorithm_oid());
    println!("thisUpdate:  {}", crl.this_update().unix_seconds);
    println!("nextUpdate:  {:?}", crl.next_update().map(|t| t.unix_seconds));
    println!("entries:     {}", crl.entry_stats().count);
    println!("signature:   NOT VERIFIED");
    for finding in assess(&crl, &AssessPolicy::new(now)).iter() {
        println!("[{:?}] {finding}", finding.severity());
    }

    if let Some(text) = args.get(2) {
        let Some(serial) = parse_hex(text) else {
            eprintln!("serial must be an even number of hex digits");
            return ExitCode::from(2);
        };
        // Without the certificate there is no issuer to compare.
        let query = LookupQuery::serial_only(Integer::from_unsigned_be(&serial));
        let answer = crl.lookup(&query);
        match answer {
            Lookup::Listed { entry, .. } => println!("LISTED, reason {:?}", entry.reason),
            Lookup::RemovedFromCrl { .. } => println!("entry says removeFromCRL"),
            _ => println!("no entry found: INCONCLUSIVE"),
        }
        for caveat in answer.caveats().iter() {
            println!("  caveat: {caveat}");
        }
    }
    ExitCode::SUCCESS
}
