//! Example: audit a synthetic response's headers. Not executed in this phase.

use embedded_sec_http_policy::{evaluate_headers, Findings, HttpPolicy, ResponseContext};

fn main() {
    let headers: [(&[u8], &[u8]); 5] = [
        (b"Server", b"synthetic-httpd/2.4"),
        (b"Content-Security-Policy", b"default-src 'self'; script-src 'self' 'unsafe-inline'"),
        (b"Set-Cookie", b"session=SYNTHETIC; Path=/; HttpOnly"),
        (b"Access-Control-Allow-Origin", b"*"),
        (b"Access-Control-Allow-Credentials", b"true"),
    ];
    let host: &[u8] = b"device.example.test";
    let mut findings = Findings::<32>::new();
    let summary = evaluate_headers(
        headers.iter().copied(),
        &ResponseContext::new(true, Some(host)),
        &HttpPolicy::recommended(),
        &mut findings,
    );
    println!("examined {} headers, {} cookies", summary.headers_examined, summary.cookies);
    for f in findings.iter() {
        println!("{f}");
    }
}
