//! Observe a short synthetic Modbus TCP exchange and print the findings.
//!
//! Run later (not run in the authoring phase): `cargo run --example observe_tcp`.

use embedded_sec_modbus_observation::{Direction, ObservationPolicy, Observer};

fn main() {
    // (direction, timestamp µs, ADU bytes). All frames are synthetic.
    let exchange: [(Direction, u64, &[u8]); 4] = [
        // Read holding registers, txn 1, unit 0x11, start 0x006B, qty 3.
        (
            Direction::Request,
            0,
            &[0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x11, 0x03, 0x00, 0x6B, 0x00, 0x03],
        ),
        // Response: byte count 6, three registers.
        (
            Direction::Response,
            1_500,
            &[
                0x00, 0x01, 0x00, 0x00, 0x00, 0x09, 0x11, 0x03, 0x06, 0x02, 0x2B, 0x00, 0x00,
                0x00, 0x64,
            ],
        ),
        // Write single register to unit 0: outside the read-only policy, and a broadcast.
        (
            Direction::Request,
            2_000,
            &[0x00, 0x02, 0x00, 0x00, 0x00, 0x06, 0x00, 0x06, 0x00, 0x01, 0x00, 0x03],
        ),
        // Exception response for an unknown transaction: Illegal Data Address.
        (
            Direction::Response,
            3_000,
            &[0x00, 0x09, 0x00, 0x00, 0x00, 0x03, 0x11, 0x83, 0x02],
        ),
    ];

    let mut observer: Observer<8, 16> = Observer::new(ObservationPolicy::read_only());
    for (direction, now_us, bytes) in exchange {
        let findings = observer.observe_tcp(bytes, direction, now_us);
        for finding in findings.iter() {
            println!("t={now_us:>6} µs {:?} {finding}", finding.severity());
        }
    }
    println!("{:?}", observer.stats());
}
