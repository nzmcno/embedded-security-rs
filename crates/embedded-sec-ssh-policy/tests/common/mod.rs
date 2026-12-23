//! Builders for synthetic messages, written from RFC 4253 and independent of the
//! crate's parser.
#![allow(dead_code)] // not every test file uses every helper

/// The algorithm lists of one side. Pairs are client to server, server to
/// client.
#[derive(Debug, Clone, Copy)]
pub struct Lists<'l> {
    pub key_exchange: &'l str,
    pub host_key: &'l str,
    pub encryption: [&'l str; 2],
    pub mac: [&'l str; 2],
    pub compression: [&'l str; 2],
}

/// A server offer without findings.
pub const SERVER: Lists<'static> = Lists {
    key_exchange: "mlkem768x25519-sha256,curve25519-sha256,ext-info-s,\
                   kex-strict-s-v00@openssh.com",
    host_key: "rsa-sha2-512,ssh-ed25519",
    encryption: ["chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr"; 2],
    mac: ["hmac-sha2-256-etm@openssh.com,hmac-sha2-256"; 2],
    compression: ["none,zlib@openssh.com"; 2],
};

/// The same offer from a client.
pub const CLIENT: Lists<'static> = Lists {
    key_exchange: "mlkem768x25519-sha256,curve25519-sha256,ext-info-c,\
                   kex-strict-c-v00@openssh.com",
    ..SERVER
};

impl Lists<'_> {
    /// The KEXINIT payload, with empty language lists.
    pub fn payload(&self) -> Vec<u8> {
        kexinit_payload(
            [
                self.key_exchange,
                self.host_key,
                self.encryption[0],
                self.encryption[1],
                self.mac[0],
                self.mac[1],
                self.compression[0],
                self.compression[1],
                "",
                "",
            ],
            0,
            0,
        )
    }
}

/// byte 20, 16-byte cookie, ten name-lists with length, boolean, reserved.
pub fn kexinit_payload(lists: [&str; 10], first_kex_packet_follows: u8, reserved: u32) -> Vec<u8> {
    let mut payload = vec![20_u8];
    payload.extend([0xC0_u8; 16]);
    for list in lists {
        payload.extend(u32::try_from(list.len()).unwrap().to_be_bytes());
        payload.extend(list.as_bytes());
    }
    payload.push(first_kex_packet_follows);
    payload.extend(reserved.to_be_bytes());
    payload
}

/// Frames a payload with the least padding: at least 4 bytes, and the total of
/// length field, padding length, payload and padding is a multiple of 8.
pub fn packet(payload: &[u8]) -> Vec<u8> {
    let unpadded = 4 + 1 + payload.len();
    let mut padding = 8 - unpadded % 8;
    if padding < 4 {
        padding += 8;
    }
    let mut bytes = Vec::new();
    bytes.extend(u32::try_from(1 + payload.len() + padding).unwrap().to_be_bytes());
    bytes.push(u8::try_from(padding).unwrap());
    bytes.extend(payload);
    bytes.resize(unpadded + padding, 0);
    bytes
}
