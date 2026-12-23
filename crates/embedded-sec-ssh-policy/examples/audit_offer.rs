//! Audits the synthetic offer of an outdated server and shows what a current
//! client would negotiate with it. No connection is opened.

use embedded_sec_ssh_policy::{
    assess_identification, assess_offer, negotiate, Finding, Identification, KexInit, Packet, Role,
    SshPolicy, SSH_MSG_KEXINIT,
};

const SERVER: [&str; 10] = [
    "diffie-hellman-group14-sha256,diffie-hellman-group1-sha1",
    "ssh-rsa,rsa-sha2-256",
    "aes128-ctr,aes128-cbc,3des-cbc",
    "aes128-ctr,aes128-cbc,3des-cbc",
    "hmac-sha2-256,hmac-md5",
    "hmac-sha2-256,hmac-md5",
    "none",
    "none",
    "",
    "",
];

const CLIENT: [&str; 10] = [
    "mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha256",
    "ssh-ed25519,rsa-sha2-256",
    "chacha20-poly1305@openssh.com,aes128-ctr",
    "chacha20-poly1305@openssh.com,aes128-ctr",
    "hmac-sha2-256-etm@openssh.com,hmac-sha2-256",
    "hmac-sha2-256-etm@openssh.com,hmac-sha2-256",
    "none",
    "none",
    "",
    "",
];

/// Builds the start of a stream as it would appear in a capture.
fn stream(identification: &str, lists: [&str; 10]) -> Vec<u8> {
    let mut payload = vec![SSH_MSG_KEXINIT];
    payload.extend([0_u8; 16]); // cookie; random in reality
    for list in lists {
        payload.extend((list.len() as u32).to_be_bytes());
        payload.extend(list.as_bytes());
    }
    payload.extend([0_u8; 5]); // first_kex_packet_follows, reserved

    // At least 4 bytes of padding, total length a multiple of 8.
    let padding = 4 + (8 - (payload.len() + 9) % 8) % 8;
    let mut stream = format!("{identification}\r\n").into_bytes();
    stream.extend(((1 + payload.len() + padding) as u32).to_be_bytes());
    stream.push(padding as u8);
    stream.extend(&payload);
    stream.extend(vec![0_u8; padding]);
    stream
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let report = |finding: Finding<'_>| println!("  [{:?}] {finding}", finding.severity());

    let server_bytes = stream("SSH-1.99-Example_0.1", SERVER);
    let (identification, rest) = Identification::parse(&server_bytes, Role::Server)?;
    let (packet, _) = Packet::parse(rest)?;
    let server = KexInit::parse(packet.payload())?;
    println!("server {}:", identification.software());
    assess_identification(&identification, report);
    assess_offer(&server, Role::Server, &SshPolicy::new(), report);

    let client_bytes = stream("SSH-2.0-Example_9.0", CLIENT);
    let (_, rest) = Identification::parse(&client_bytes, Role::Client)?;
    let (packet, _) = Packet::parse(rest)?;
    let client = KexInit::parse(packet.payload())?;

    // The weak algorithms are offered, but this client does not agree to them.
    let result = negotiate(&client, &server);
    println!("negotiated:");
    println!("  key exchange {:?}", result.key_exchange);
    println!("  host key     {:?}", result.host_key);
    println!("  cipher       {:?}", result.encryption.client_to_server);
    println!("  mac          {:?}", result.mac.client_to_server);
    println!("  strict kex   {}", result.strict_kex);
    Ok(())
}
