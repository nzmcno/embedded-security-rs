//! Host-side example: summarise one DER certificate file the operator is
//! authorized to inspect.
//!
//! ```text
//! cargo run --example summarize -- path/to/cert.der
//! ```
//!
//! Not executed in this phase.

use embedded_sec_certificate_summary::parse_certificate;

fn main() {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: summarize <cert.der>");
        std::process::exit(2);
    };
    let der = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("cannot read {path}: {e}");
            std::process::exit(1);
        }
    };
    let summary = match parse_certificate(&der) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("not a supported DER certificate: {e}");
            std::process::exit(1);
        }
    };

    println!("version:            {:?}", summary.version);
    println!("signature:          {:?}", summary.signature_algorithm);
    println!("not_before (unix):  {}", summary.validity.not_before);
    println!("not_after (unix):   {}", summary.validity.not_after);
    println!(
        "public key:         {:?} ({:?} bits)",
        summary.public_key.algorithm, summary.public_key.key_bits
    );
    println!("self-issued:        {}", summary.self_issued);
    println!("CA:                 {}", summary.is_ca());
    if let Some(cn) = summary.subject.common_name.as_ref().and_then(|c| c.as_str()) {
        println!("subject CN:         {cn}");
    }
    if let Some(san) = &summary.subject_alt_names {
        for name in san.dns_names() {
            if let Some(n) = name.as_str() {
                println!("SAN DNS:            {n}");
            }
        }
        if san.dns_names_truncated() {
            println!("SAN DNS:            ... ({} total)", san.dns_count);
        }
    }
}
