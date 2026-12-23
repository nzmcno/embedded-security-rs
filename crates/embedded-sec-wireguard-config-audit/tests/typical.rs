//! Typical good configurations. The numbers of findings are those of the README
//! and the specification.

mod common;

use common::{audit, found, peer, peer_key, INTERFACE, PRESHARED_KEY, PRIVATE_KEY};
use embedded_sec_wireguard_config_audit::{
    audit_settings, audit_text, Consumer, InterfaceSettings, KeyStatus, PeerSettings, Prefix,
    PublicKey,
};

fn road_warrior(endpoint: &str, keepalive: &str) -> String {
    let key = peer_key(1);
    format!(
        "[Interface]
# laptop
Address = 10.0.0.2/32, fd00::2/128
DNS = 10.0.0.1, fd00::1
PrivateKey = {PRIVATE_KEY}

[Peer]
PublicKey = {key}
PresharedKey = {PRESHARED_KEY}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = {endpoint}
{keepalive}
"
    )
}

#[test]
fn road_warrior_with_full_tunnel() {
    let text = road_warrior("198.51.100.2:51820", "PersistentKeepalive = 25");
    assert_eq!(found(&audit(&text)), [""; 0]);

    let text = road_warrior("vpn.example.com:51820", "");
    assert_eq!(
        found(&audit(&text)),
        ["info WGA-ENDPOINT-NAME 7", "info WGA-KEEPALIVE-OFF 7"]
    );
}

#[test]
fn site_to_site() {
    let remote = peer(
        1,
        "10.0.0.2/32, 192.168.2.0/24",
        "Endpoint = 198.51.100.2:51820\n",
    );
    let text = format!("{INTERFACE}{remote}");
    assert_eq!(found(&audit(&text)), ["info WGA-KEEPALIVE-OFF 5"]);
}

#[test]
fn server_with_20_peers() {
    let mut text = format!(
        "{INTERFACE}PostUp = nft -f /etc/wireguard/up.nft\n\
         PostDown = nft -f /etc/wireguard/down.nft\n"
    );
    for number in 1..=20 {
        let host = number + 1;
        let list = format!("10.0.0.{host}/32, fd00::{host}/128");
        text += &peer(number, &list, "");
    }
    let findings = audit_text::<20, 40, 8>(text.as_bytes(), Consumer::WgQuick);
    assert_eq!(found(&findings), ["info WGA-HOOK 5", "info WGA-HOOK 6"]);
}

#[test]
fn esp32_node_with_one_peer() {
    let private_key = KeyStatus::from_base64(PRIVATE_KEY.as_bytes());
    let interface = InterfaceSettings::new(private_key);
    let address = [192, 168, 4, 0].into();
    let allowed_ips = [Prefix::from_netmask(address, [255, 255, 255, 0].into()).unwrap()];
    let gateway = PublicKey::from_base64(peer_key(1).as_bytes());
    let peers = [PeerSettings::new(gateway, &allowed_ips)
        .with_endpoint("198.51.100.2", 51820)
        .with_keepalive(25)];
    assert!(audit_settings::<1, 1, 8>(&interface, &peers).is_empty());
}
