//! Synthetic MQTT packet builders for tests (test-only, std).
#![allow(dead_code)]

/// Encodes a Variable Byte Integer (MQTT 3.1.1 §2.2.3 algorithm).
pub fn encode_vbi(mut value: u32, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value % 128) as u8;
        value /= 128;
        if value > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Fixed header byte + Remaining Length + body.
pub fn frame(first: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![first];
    encode_vbi(u32::try_from(body.len()).unwrap(), &mut out);
    out.extend_from_slice(body);
    out
}

/// Two-byte length prefix + bytes.
pub fn field(bytes: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&u16::try_from(bytes.len()).unwrap().to_be_bytes());
    out.extend_from_slice(bytes);
}

/// CONNECT description. `flags` is written verbatim so tests can build
/// inconsistent packets; optional fields are written when `Some`.
pub struct ConnectSpec<'a> {
    pub name: &'a str,
    pub level: u8,
    pub flags: u8,
    pub keep_alive: u16,
    pub client_id: &'a str,
    pub will: Option<(&'a str, &'a str)>,
    pub username: Option<&'a str>,
    pub password: Option<&'a str>,
}

impl ConnectSpec<'static> {
    /// MQTT 3.1.1, clean session, keep alive 60, client id "dev-1".
    pub fn v311() -> Self {
        Self {
            name: "MQTT",
            level: 4,
            flags: 0x02,
            keep_alive: 60,
            client_id: "dev-1",
            will: None,
            username: None,
            password: None,
        }
    }
}

impl ConnectSpec<'_> {
    pub fn build(&self) -> Vec<u8> {
        let mut body = Vec::new();
        field(self.name.as_bytes(), &mut body);
        body.push(self.level);
        body.push(self.flags);
        body.extend_from_slice(&self.keep_alive.to_be_bytes());
        if self.level == 5 {
            body.push(0x00); // empty CONNECT property block
        }
        field(self.client_id.as_bytes(), &mut body);
        if let Some((topic, message)) = self.will {
            if self.level == 5 {
                body.push(0x00); // empty will property block
            }
            field(topic.as_bytes(), &mut body);
            field(message.as_bytes(), &mut body);
        }
        if let Some(user) = self.username {
            field(user.as_bytes(), &mut body);
        }
        if let Some(pass) = self.password {
            field(pass.as_bytes(), &mut body);
        }
        frame(0x10, &body)
    }
}

/// PUBLISH with the given flag nibble, topic, packet id (written when
/// `Some`), optional v5 empty property block and payload.
pub fn publish(flags: u8, topic: &str, packet_id: Option<u16>, v5: bool, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    field(topic.as_bytes(), &mut body);
    if let Some(id) = packet_id {
        body.extend_from_slice(&id.to_be_bytes());
    }
    if v5 {
        body.push(0x00);
    }
    body.extend_from_slice(payload);
    frame(0x30 | (flags & 0x0F), &body)
}

/// SUBSCRIBE (flags 0010) with (filter, options) entries.
pub fn subscribe(packet_id: u16, v5: bool, entries: &[(&str, u8)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&packet_id.to_be_bytes());
    if v5 {
        body.push(0x00);
    }
    for (filter, options) in entries {
        field(filter.as_bytes(), &mut body);
        body.push(*options);
    }
    frame(0x82, &body)
}

/// UNSUBSCRIBE (flags 0010) with topic filters.
pub fn unsubscribe(packet_id: u16, filters: &[&str]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&packet_id.to_be_bytes());
    for filter in filters {
        field(filter.as_bytes(), &mut body);
    }
    frame(0xA2, &body)
}
