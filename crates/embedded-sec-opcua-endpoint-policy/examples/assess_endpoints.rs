//! Judges a made-up endpoint list, typed and encoded.

use embedded_sec_opcua_endpoint_policy::{
    assess, ApplicationType, CertificatePresence, DecodeError, DecodeLimits, EndpointDescription,
    EndpointList, Findings, Policy, SecurityMode, TokenType, UserToken,
};

const NONE: &str = "http://opcfoundation.org/UA/SecurityPolicy#None";
const BASIC256SHA256: &str = "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256";
const TCP: &str = "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary";

fn report(title: &str, list: &EndpointList<'_>) {
    let mut findings = Findings::<64>::new();
    let result = assess(list, &Policy::new(), &mut findings);
    println!("{title}: {} endpoints", result.endpoints);
    for finding in findings.iter() {
        println!("  {finding}");
    }
    if findings.dropped() != 0 {
        println!("  incomplete: {} findings did not fit", findings.dropped());
    }
}

/// Length prefix and text.
fn push(out: &mut Vec<u8>, text: &str) {
    let length = i32::try_from(text.len()).unwrap_or(0);
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(text.as_bytes());
}

fn main() -> Result<(), DecodeError> {
    // 1. Typed: for example from an OPC UA library or from the server's own
    //    configuration.
    let tokens = [
        UserToken::new(TokenType::Anonymous),
        UserToken::new(TokenType::UserName),
    ];
    let base = |mode, policy| {
        EndpointDescription::new(mode, policy)
            .with_endpoint_url("opc.tcp://plant.example.test:4840")
            .with_transport_profile_uri(TCP)
            .with_application_type(ApplicationType::Server)
            .with_server_certificate(CertificatePresence::Present)
    };
    let endpoints = [
        base(SecurityMode::None, NONE)
            .with_security_level(0)
            .with_tokens(&tokens),
        base(SecurityMode::SignAndEncrypt, BASIC256SHA256)
            .with_security_level(3)
            .with_tokens(&tokens[1..]),
    ];
    report("typed", &EndpointList::new(&endpoints));

    // 2. Encoded: the array out of a GetEndpoints response.
    let mut input = Vec::new();
    input.extend_from_slice(&1i32.to_le_bytes()); // one endpoint
    push(&mut input, "opc.tcp://plant.example.test:4840");
    push(&mut input, "urn:example:plant-server"); // application URI
    push(&mut input, ""); // product URI
    input.push(0); // application name: neither locale nor text
    input.extend_from_slice(&0i32.to_le_bytes()); // server
    push(&mut input, ""); // gateway server URI
    push(&mut input, ""); // discovery profile URI
    input.extend_from_slice(&(-1i32).to_le_bytes()); // discovery URLs: null
    push(&mut input, ""); // no certificate
    input.extend_from_slice(&1i32.to_le_bytes()); // mode None
    push(&mut input, NONE);
    input.extend_from_slice(&0i32.to_le_bytes()); // no user token policies
    push(&mut input, TCP);
    input.push(0); // security level
    let list = EndpointList::decode(&input, &DecodeLimits::new())?;
    report("encoded", &list);
    Ok(())
}
