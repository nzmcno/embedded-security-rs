//! Passes samples on only while the source is operational, and gives up after a
//! limited number of restarts. The source is simulated and not random.
//! Authored, not executed (Validation: NOT_RUN). Host example (uses std).

use embedded_sec_rng_health::{
    Config, Error, FalseAlarmRate, HealthMonitor, MinEntropy, Readiness,
};

const MAX_FAILURES: u32 = 3;

/// Stands in for an ADC. It works for a while and then gets stuck.
struct SimulatedSource {
    reads: u32,
    stuck_after: u32,
}

impl SimulatedSource {
    fn read(&mut self) -> u32 {
        self.reads += 1;
        if self.reads > self.stuck_after {
            0
        } else {
            self.reads % 256
        }
    }
}

fn main() -> Result<(), Error> {
    // 8-bit samples. 2 bits of min-entropy per sample is an invented figure; a real
    // one comes from an assessment of the raw source.
    let config = Config::new(
        8,
        MinEntropy::from_millibits(2000)?,
        FalseAlarmRate::from_exponent(30)?,
    )?;
    println!(
        "cutoffs: {} in a row, {} in {} samples",
        config.repetition_cutoff(),
        config.proportion_cutoff(),
        config.window()
    );

    let mut source = SimulatedSource { reads: 0, stuck_after: 5000 };
    let mut monitor = HealthMonitor::new(config);
    let mut used = 0u32;
    while monitor.failure_count() < MAX_FAILURES {
        match monitor.observe(source.read()) {
            // Hand the sample to the conditioner here.
            Ok(Readiness::Operational) => used += 1,
            Ok(Readiness::StartingUp { .. }) => {}
            Err(failure) => {
                println!("read {}: {failure}; restarting", source.reads);
                monitor.restart();
            }
        }
    }
    println!("giving up after {MAX_FAILURES} failures; {used} samples were used");
    Ok(())
}
