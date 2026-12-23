//! Guards two interfaces that share one credential. Storage, clock and the
//! result of the credential check are simulated; no credential is involved.

use std::error::Error;
use std::fmt;

use embedded_sec_auth_throttle::{
    DecodeError, Limits, Now, Record, Recovery, Refusal, Slot, StoredState, Throttle, RECORD_LEN,
};

const PANEL: usize = 0;
const NETWORK: usize = 1;

#[derive(Debug)]
struct WriteError;

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("read-back differs from the record")
    }
}

impl Error for WriteError {}

/// Two slots, written alternately, so that a power cut never destroys the only
/// valid record.
struct Storage {
    slots: [[u8; RECORD_LEN]; 2],
    next: Slot,
}

impl Storage {
    fn write(&mut self, record: &Record) -> Result<(), WriteError> {
        let slot = &mut self.slots[self.next.index()];
        slot.copy_from_slice(record.as_bytes());
        // A real driver reads the flash back here.
        if &*slot != record.as_bytes() {
            return Err(WriteError);
        }
        self.next = self.next.other();
        Ok(())
    }
}

fn boot(storage: &mut Storage, provisioned: bool, now: Now) -> Result<Throttle<2>, WriteError> {
    let limits = Limits::default();
    match StoredState::decode_newest(&storage.slots[0], &storage.slots[1]) {
        Ok((newest, state)) => {
            storage.next = newest.other();
            Ok(Throttle::restore(limits, state, now))
        }
        Err(error) => {
            // Erased storage means "first boot" only if provisioning says so.
            let recovery = if error == DecodeError::Erased && !provisioned {
                Recovery::FirstBoot
            } else {
                Recovery::LongestDelay
            };
            println!("{error}: starting with {recovery:?}");
            let throttle = Throttle::recover(limits, recovery, now);
            // Replace a record that is still readable first. In the other order,
            // a power cut in between would bring that older state back.
            let second_is_readable = StoredState::<2>::decode(&storage.slots[1]).is_ok();
            storage.next = if second_is_readable { Slot::Second } else { Slot::First };
            storage.write(&throttle.record())?;
            storage.write(&throttle.record())?;
            Ok(throttle)
        }
    }
}

/// One login. `check_credential` stands for the device's own verification.
fn login(
    throttle: &mut Throttle<2>,
    storage: &mut Storage,
    interface: usize,
    now: Now,
    check_credential: impl FnOnce() -> bool,
) -> Result<bool, Box<dyn Error>> {
    // Counted and stored first; checked afterwards.
    let permit = throttle.begin(interface, now)?.persist_with(|record| storage.write(record))?;
    if check_credential() {
        throttle.record_success(permit)?.persist_with(|record| storage.write(record))?;
        Ok(true)
    } else {
        permit.fail();
        Ok(false)
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut storage = Storage { slots: [[0xFF; RECORD_LEN]; 2], next: Slot::First };
    let mut throttle = boot(&mut storage, false, Now::uptime(0))?;

    // Six wrong attempts over the network. The sixth is refused.
    for second in 1..=6 {
        let now = Now::uptime(second * 1_000);
        match login(&mut throttle, &mut storage, NETWORK, now, || false) {
            Ok(_) => println!("network, {second} s: wrong"),
            Err(error) => println!("network, {second} s: {error}"),
        }
    }

    // The owner at the panel is not held up.
    let accepted = login(&mut throttle, &mut storage, PANEL, Now::uptime(7_000), || true)?;
    println!("panel: accepted = {accepted}");

    // Cutting the power does not help the attacker: the full wait runs again.
    let mut throttle = boot(&mut storage, true, Now::uptime(0))?;
    if let Err(Refusal::Wait { remaining_ms, .. }) = throttle.check(NETWORK, Now::uptime(0)) {
        println!("network after a reboot: wait {remaining_ms} ms");
    }

    let day_ms = 24 * 60 * 60 * 1_000;
    println!("guesses per day: at most {}", Limits::default().guesses_within(2, day_ms));
    Ok(())
}
