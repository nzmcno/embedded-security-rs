//! Builder for synthetic endpoint lists in OPC UA Binary, written from
//! OPC 10000-6, 5.2, independently of the decoder.
#![allow(dead_code)]

pub const NONE: &str = "http://opcfoundation.org/UA/SecurityPolicy#None";
pub const BASIC128: &str = "http://opcfoundation.org/UA/SecurityPolicy#Basic128Rsa15";
pub const BASIC256: &str = "http://opcfoundation.org/UA/SecurityPolicy#Basic256";
pub const BASIC256SHA256: &str = "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256";
pub const AES256: &str = "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss";
pub const ECC_OLD: &str = "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256";
pub const ECC_NEW: &str = "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256_AesGcm";

pub const TCP: &str = "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary";
pub const HTTPS: &str = "http://opcfoundation.org/UA-Profile/Transport/https-uabinary";
pub const WSS: &str = "http://opcfoundation.org/UA-Profile/Transport/wss-uasc-uabinary";
pub const WSS_JSON: &str = "http://opcfoundation.org/UA-Profile/Transport/wss-uajson";
pub const SOAP: &str = "http://opcfoundation.org/UA-Profile/Transport/soaphttp-wssc-uabinary";

pub const TCP_URL: &str = "opc.tcp://plant.example.test:4840/line1";
pub const HTTPS_URL: &str = "https://plant.example.test/line1";
pub const HTTP_URL: &str = "http://plant.example.test/line1";
pub const WSS_URL: &str = "opc.wss://plant.example.test/line1";

/// String, ByteString: `None` is null.
pub fn string(out: &mut Vec<u8>, value: Option<&[u8]>) {
    match value {
        None => out.extend_from_slice(&(-1i32).to_le_bytes()),
        Some(value) => {
            let length = i32::try_from(value.len()).expect("short test value");
            out.extend_from_slice(&length.to_le_bytes());
            out.extend_from_slice(value);
        }
    }
}

/// Array count: `None` is null.
pub fn count(out: &mut Vec<u8>, count: Option<usize>) {
    let count = count.map_or(-1, |n| i32::try_from(n).expect("short test array"));
    out.extend_from_slice(&count.to_le_bytes());
}

#[derive(Debug, Clone)]
pub struct Token {
    pub id: Option<Vec<u8>>,
    pub token_type: i32,
    pub policy: Option<Vec<u8>>,
}

impl Token {
    pub fn new(token_type: i32) -> Self {
        Self {
            id: Some(b"token-id-1".to_vec()),
            token_type,
            policy: None,
        }
    }

    pub fn policy(mut self, uri: &str) -> Self {
        self.policy = Some(uri.as_bytes().to_vec());
        self
    }

    fn encode(&self, out: &mut Vec<u8>) {
        string(out, self.id.as_deref());
        out.extend_from_slice(&self.token_type.to_le_bytes());
        string(out, Some(b"urn:example:issued-type"));
        string(out, Some(b"https://issuer.example.test"));
        string(out, self.policy.as_deref());
    }
}

#[derive(Debug, Clone)]
pub struct Endpoint {
    pub url: Option<Vec<u8>>,
    pub application_uri: Option<Vec<u8>>,
    /// Mask, then the parts that the mask announces.
    pub application_name: Vec<u8>,
    pub application_type: i32,
    pub discovery_urls: Option<Vec<Vec<u8>>>,
    pub certificate: Option<Vec<u8>>,
    pub mode: i32,
    pub policy: Option<Vec<u8>>,
    pub tokens: Option<Vec<Token>>,
    pub transport: Option<Vec<u8>>,
    pub level: u8,
}

impl Endpoint {
    pub fn new(mode: i32, policy: &str, level: u8, tokens: Vec<Token>) -> Self {
        let mut application_name = vec![0x03];
        string(&mut application_name, Some(b"en"));
        string(&mut application_name, Some(b"Example Plant Server"));
        Self {
            url: Some(TCP_URL.into()),
            application_uri: Some(b"urn:example:plant-server".to_vec()),
            application_name,
            application_type: 0,
            discovery_urls: Some(vec![TCP_URL.into()]),
            certificate: Some(vec![0x30, 0x82, 0xC3, 0xA7]),
            mode,
            policy: Some(policy.into()),
            tokens: Some(tokens),
            transport: Some(TCP.into()),
            level,
        }
    }

    pub fn on(mut self, url: &str, transport: &str) -> Self {
        self.url = Some(url.into());
        self.transport = Some(transport.into());
        self
    }

    fn encode(&self, out: &mut Vec<u8>) {
        string(out, self.url.as_deref());
        string(out, self.application_uri.as_deref());
        string(out, Some(b"urn:example:product"));
        out.extend_from_slice(&self.application_name);
        out.extend_from_slice(&self.application_type.to_le_bytes());
        string(out, None);
        string(out, None);
        count(out, self.discovery_urls.as_ref().map(Vec::len));
        for url in self.discovery_urls.iter().flatten() {
            string(out, Some(url));
        }
        string(out, self.certificate.as_deref());
        out.extend_from_slice(&self.mode.to_le_bytes());
        string(out, self.policy.as_deref());
        count(out, self.tokens.as_ref().map(Vec::len));
        for token in self.tokens.iter().flatten() {
            token.encode(out);
        }
        string(out, self.transport.as_deref());
        out.push(self.level);
    }
}

pub fn encode(endpoints: &[Endpoint]) -> Vec<u8> {
    let mut out = Vec::new();
    count(&mut out, Some(endpoints.len()));
    for endpoint in endpoints {
        endpoint.encode(&mut out);
    }
    out
}
