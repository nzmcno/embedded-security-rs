//! Matches a synthetic inventory against synthetic advisories and prints the findings.
//! Host example (std used for printing only). Authored, not executed.

use core::ops::ControlFlow;

use embedded_sec_advisory_match::{
    match_inventory, Advisory, Affected, Event, Evidence, MatchConfig, Outcome, Package,
    PackageVersion, Range, RangeType,
};

fn main() {
    // A host tool would fill these records from decoded OSV JSON.
    let parser_events = [
        Event::Introduced("1.0.0"),
        Event::Fixed("1.0.2"),
        Event::Introduced("3.0.0"),
        Event::Fixed("3.2.5"),
    ];
    let parser_ranges = [Range::new(RangeType::Semver, &parser_events)];
    let parser_affected =
        [Affected::new(Package::new("crates.io", "example-parser"), &parser_ranges, &[])];

    let tool_events = [Event::Introduced("0"), Event::Fixed("4.1")];
    let tool_ranges = [Range::new(RangeType::Ecosystem, &tool_events)];
    let tool_affected =
        [Affected::new(Package::new("PyPI", "example-tool"), &tool_ranges, &["4.0"])];

    let advisories = [
        Advisory::new("EXAMPLE-0001", &parser_affected).with_severity("HIGH"),
        Advisory::new("EXAMPLE-0002", &tool_affected),
    ];
    let inventory = [
        PackageVersion::new("crates.io", "example-parser", "3.1.0"),
        PackageVersion::new("crates.io", "example-parser", "3.2.5"),
        PackageVersion::new("PyPI", "example-tool", "4.0"),
        PackageVersion::new("PyPI", "example-tool", "3.9"),
    ];

    let summary = match_inventory(&inventory, &advisories, &MatchConfig::new(), |finding| {
        let item = &inventory[finding.package_index];
        print!("{} {}: {} ", item.package.name, item.version, finding.advisory_id);
        match finding.outcome {
            Outcome::Affected(Evidence::Range { hit, .. }) => {
                println!("affected since {}, fixed in {:?}", hit.introduced, hit.fixed_hint());
            }
            Outcome::Affected(_) => println!("affected (listed version)"),
            Outcome::Indeterminate(detail) => println!("needs manual review: {}", detail.reason),
            _ => println!("unrecognized outcome"),
        }
        ControlFlow::Continue(())
    });

    println!(
        "{} affected, {} indeterminate, {} not affected, complete: {}",
        summary.affected,
        summary.indeterminate,
        summary.not_affected,
        summary.is_complete()
    );
}
