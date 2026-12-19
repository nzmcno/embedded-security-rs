//! Feeds one hand-encoded synthetic mDNS response into an inventory and
//! prints the resulting entry and findings. Authored, not executed.

use embedded_sec_mdns_inventory::{Inventory, MdnsPolicy, Message};

/// Response with three compressed answers. Addresses use the RFC 5737
/// documentation range.
const DATAGRAM: &[u8] = &[
    // 0: ID 0, flags QR=1 AA=1, QD=0 AN=3 NS=0 AR=0
    0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00,
    // 12: "_ipp" (12) "_tcp" (17) "local" (22) root (28)
    0x04, b'_', b'i', b'p', b'p', 0x04, b'_', b't', b'c', b'p', 0x05, b'l', b'o', b'c', b'a', b'l',
    0x00,
    // 29: TYPE PTR, CLASS IN, TTL 120, RDLENGTH 10
    0x00, 0x0C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x0A,
    // 39: "Printer" + pointer to 12  => Printer._ipp._tcp.local
    0x07, b'P', b'r', b'i', b'n', b't', b'e', b'r', 0xC0, 0x0C,
    // 49: owner = pointer to 39
    0xC0, 0x27,
    // 51: TYPE SRV, CLASS IN + cache-flush, TTL 120, RDLENGTH 10
    0x00, 0x21, 0x80, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x0A,
    // 61: priority 0, weight 0, port 631 (0x0277)
    0x00, 0x00, 0x00, 0x00, 0x02, 0x77,
    // 67: target "h" + pointer to "local" at 22  => h.local
    0x01, b'h', 0xC0, 0x16,
    // 71: owner = pointer to 67 (h.local)
    0xC0, 0x43,
    // 73: TYPE A, CLASS IN + cache-flush, TTL 120, RDLENGTH 4
    0x00, 0x01, 0x80, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04,
    // 83: 192.0.2.10
    0xC0, 0x00, 0x02, 0x0A,
];

fn main() {
    let msg = match Message::parse(DATAGRAM) {
        Ok(m) => m,
        Err(e) => {
            println!("rejected: {e}");
            return;
        }
    };
    let watch: &[&[u8]] = &[&b"serial"[..]];
    let policy = MdnsPolicy::new().with_txt_key_watchlist(watch);
    let mut inventory: Inventory<8> = Inventory::new();
    let summary = inventory.observe(&msg, 0, &policy, |f| println!("finding: {f}"));
    println!("records: {}", summary.records);
    for inst in inventory.iter() {
        // Display is the explicit opt-in to print names; Debug is redacted.
        println!(
            "{} type={} host={} port={:?} addrs={:?}",
            inst.instance_name(),
            inst.service_type(),
            inst.target(),
            inst.port(),
            inst.addresses()
        );
    }
}
