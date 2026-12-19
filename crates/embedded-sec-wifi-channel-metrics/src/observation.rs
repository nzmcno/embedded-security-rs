//! Validated caller-supplied observations.

use crate::channel::Channel;
use crate::Error;

/// Lowest accepted RSSI / noise-floor value in dBm.
pub const RSSI_MIN_DBM: i8 = -127;

/// Highest accepted RSSI / noise-floor value in dBm.
///
/// The range `-127..=0` is a design choice of this crate to reject obviously
/// invalid driver values (positive dBm, or the `-128` value some drivers use
/// as "unknown"); it is not a limit taken from IEEE 802.11.
pub const RSSI_MAX_DBM: i8 = 0;

fn level_in_range(v: i8) -> bool {
    (RSSI_MIN_DBM..=RSSI_MAX_DBM).contains(&v)
}

/// One received-signal observation on a channel, e.g. a beacon or probe
/// response heard during an authorized survey.
///
/// The timestamp is supplied by the caller (any monotonic millisecond clock);
/// the crate never reads a clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Observation {
    channel: Channel,
    rssi_dbm: i8,
    noise_floor_dbm: Option<i8>,
    timestamp_ms: u64,
}

impl Observation {
    /// Creates an observation without a noise floor.
    ///
    /// # Errors
    ///
    /// [`Error::RssiOutOfRange`] if `rssi_dbm` is outside
    /// [`RSSI_MIN_DBM`]`..=`[`RSSI_MAX_DBM`].
    pub fn new(channel: Channel, rssi_dbm: i8, timestamp_ms: u64) -> Result<Self, Error> {
        if !level_in_range(rssi_dbm) {
            return Err(Error::RssiOutOfRange(rssi_dbm));
        }
        Ok(Self {
            channel,
            rssi_dbm,
            noise_floor_dbm: None,
            timestamp_ms,
        })
    }

    /// Attaches a noise floor measurement.
    ///
    /// # Errors
    ///
    /// [`Error::NoiseFloorOutOfRange`] if the value is outside
    /// [`RSSI_MIN_DBM`]`..=`[`RSSI_MAX_DBM`].
    pub fn with_noise_floor(mut self, noise_floor_dbm: i8) -> Result<Self, Error> {
        if !level_in_range(noise_floor_dbm) {
            return Err(Error::NoiseFloorOutOfRange(noise_floor_dbm));
        }
        self.noise_floor_dbm = Some(noise_floor_dbm);
        Ok(self)
    }

    /// Channel the signal was received on.
    #[must_use]
    pub const fn channel(&self) -> Channel {
        self.channel
    }

    /// Received signal strength in dBm.
    #[must_use]
    pub const fn rssi_dbm(&self) -> i8 {
        self.rssi_dbm
    }

    /// Noise floor in dBm, if supplied.
    #[must_use]
    pub const fn noise_floor_dbm(&self) -> Option<i8> {
        self.noise_floor_dbm
    }

    /// Signal-to-noise ratio in dB (`rssi - noise_floor`), if a noise floor
    /// was supplied. Range `-127..=127`.
    #[must_use]
    pub fn snr_db(&self) -> Option<i16> {
        self.noise_floor_dbm
            .map(|noise| i16::from(self.rssi_dbm) - i16::from(noise))
    }

    /// Caller-supplied timestamp in milliseconds.
    #[must_use]
    pub const fn timestamp_ms(&self) -> u64 {
        self.timestamp_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::Band;

    fn ch6() -> Channel {
        Channel::new(Band::Ghz2_4, 6).unwrap()
    }

    #[test]
    fn rssi_range_boundaries() {
        assert_eq!(
            Observation::new(ch6(), -128, 0),
            Err(Error::RssiOutOfRange(-128))
        );
        assert!(Observation::new(ch6(), -127, 0).is_ok());
        assert!(Observation::new(ch6(), 0, 0).is_ok());
        assert_eq!(Observation::new(ch6(), 1, 0), Err(Error::RssiOutOfRange(1)));
        assert_eq!(
            Observation::new(ch6(), i8::MAX, 0),
            Err(Error::RssiOutOfRange(i8::MAX))
        );
    }

    #[test]
    fn noise_floor_range_and_snr() {
        let o = Observation::new(ch6(), -40, 7).unwrap();
        assert_eq!(o.snr_db(), None);
        assert_eq!(
            o.with_noise_floor(-128),
            Err(Error::NoiseFloorOutOfRange(-128))
        );
        assert_eq!(o.with_noise_floor(3), Err(Error::NoiseFloorOutOfRange(3)));
        let o = o.with_noise_floor(-95).unwrap();
        assert_eq!(o.noise_floor_dbm(), Some(-95));
        assert_eq!(o.snr_db(), Some(55));
        assert_eq!(o.timestamp_ms(), 7);
    }

    #[test]
    fn snr_extremes_fit() {
        let o = Observation::new(ch6(), 0, 0)
            .unwrap()
            .with_noise_floor(-127)
            .unwrap();
        assert_eq!(o.snr_db(), Some(127));
        let o = Observation::new(ch6(), -127, 0)
            .unwrap()
            .with_noise_floor(0)
            .unwrap();
        assert_eq!(o.snr_db(), Some(-127));
    }
}
