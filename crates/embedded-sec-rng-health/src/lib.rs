//! `embedded-sec-rng-health`: streaming health tests for raw noise-source samples,
//! after NIST SP 800-90B (January 2018), sections 4.3 and 4.4.
//!
//! **Experimental source.** Code and tests authored but not compiled or executed.
//! ESP32 compatibility is a design target, not a verified claim. Not ready for
//! production use. This is an implementation of published tests that nobody has
//! run; it is not validated for or compliant with SP 800-90B.
//!
//! [`HealthMonitor`] runs the repetition count test and the adaptive proportion
//! test on every sample. It withholds approval until a start-up phase of at least
//! 1024 consecutive samples has passed, and it latches the first failure until
//! [`HealthMonitor::restart`]. [`Config`] computes the cutoffs from the assessed
//! min-entropy and the accepted false alarm rate without floating point.
//!
//! ```
//! use embedded_sec_rng_health::{
//!     Config, Error, Failure, FalseAlarmRate, HealthMonitor, MinEntropy, Readiness,
//! };
//!
//! fn config() -> Result<Config, Error> {
//!     // 8-bit samples, assessed at 4.5 bits of min-entropy each, alpha = 2^-30.
//!     Config::new(
//!         8,
//!         MinEntropy::from_millibits(4500)?,
//!         FalseAlarmRate::from_exponent(30)?,
//!     )
//! }
//!
//! let mut monitor = HealthMonitor::new(config()?);
//! assert_eq!(monitor.observe(17), Ok(Readiness::StartingUp { remaining: 1023 }));
//!
//! // A stuck source fails: 1 + ceil(30 / 4.5) = 8 equal samples in a row.
//! assert_eq!(monitor.observe_all([17; 7]), Err(Failure::RepetitionCount));
//! assert_eq!(monitor.observe(42), Err(Failure::RepetitionCount));
//! assert!(!monitor.is_operational());
//! # Ok::<(), Error>(())
//! ```
//!
//! # What the tests can show
//!
//! They detect gross failures: a stuck source, or one value that has become far too
//! frequent. They do not measure entropy. A counter, a short repeating pattern of a
//! binary source or the output of a deterministic generator can pass both.
//!
//! # Raw samples only
//!
//! Feed the digitised output of the noise source before any conditioning. Conditioned
//! or DRBG output looks random even if the source behind it is dead, so passing the
//! tests there says almost nothing.
//!
//! **This applies to the ESP32 RNG register.** On the ESP32-S3, ADC and clock noise is
//! fed into a random number generator, and `RNG_DATA_REG` returns the output of that
//! generator ([Technical Reference Manual][trm] v1.8, section 25.3). Without an active
//! noise source the output is pseudo-random ([ESP-IDF documentation][idf]). The tests
//! can notice a stuck register or a broken driver there. They cannot tell whether a
//! noise source is enabled.
//!
//! [trm]: https://www.espressif.com/sites/default/files/documentation/esp32-s3_technical_reference_manual_en.pdf
//! [idf]: https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/system/random.html
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod config;
mod cutoff;
mod error;
mod monitor;
mod upward;

pub use config::{Config, FalseAlarmRate, MinEntropy, MIN_STARTUP_SAMPLES};
pub use error::{Error, Failure};
pub use monitor::{HealthMonitor, Readiness};
