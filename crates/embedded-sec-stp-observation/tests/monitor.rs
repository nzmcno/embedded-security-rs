//! Findings of the monitor, one behaviour per test.

mod common;

use common::*;
use embedded_sec_stp_observation::{
    BpduKind, BridgeId, Deviation, Error, ExpectedBridge, Finding, FindingKind, Findings, Outcome,
    ProtocolVariant, RootChangeReason, SegmentKind, Severity, StpMonitor, StpMonitorConfig,
    StpPolicy, Table, TopologyChangeSignal, TreeId, VectorIssue, MAX_FINDINGS_PER_FRAME,
};

type Monitor = StpMonitor<2, 4>;
type Out = Findings<MAX_FINDINGS_PER_FRAME>;

const HOUR: u64 = 3_600_000;

fn monitor() -> Monitor {
    StpMonitor::new(StpMonitorConfig::DEFAULT)
}

/// Feeds one frame and returns its findings.
fn feed<const T: usize, const B: usize>(
    m: &mut StpMonitor<T, B>,
    policy: &StpPolicy<'_>,
    frame: &[u8],
    now_ms: u64,
) -> Vec<Finding> {
    let mut out = Out::new();
    m.observe_frame(policy, frame, now_ms, &mut out);
    assert_eq!(out.dropped(), 0);
    out.iter().copied().collect()
}

fn kinds(findings: &[Finding]) -> Vec<FindingKind> {
    findings.iter().map(Finding::kind).collect()
}

/// The bound is reached, not only respected.
#[test]
fn one_frame_can_cause_the_documented_maximum() {
    let policy = StpPolicy {
        segment: SegmentKind::Edge { switch: None },
        expected_roots: Some(&[]),
        expected_bridges: Some(&[]),
        expected_variant: Some(ProtocolVariant::Mstp),
    };
    let mut m: Monitor = StpMonitor::new(StpMonitorConfig {
        tc_burst_count: 1,
        ..StpMonitorConfig::DEFAULT
    });
    feed(&mut m, &policy, &Spec::rst(CORE, ACCESS).frame(), 0);
    let worst = Spec {
        flags: DESIGNATED | TC | 0x80,             // unused bit
        cost: 0,                                   // but BACKUP is not the root
        timers: [0x0000, 0x0500, 0x0200, 0x0F00], // max age 5 s
        ..Spec::rst(STRANGER, BACKUP)
    };
    let f = feed(&mut m, &policy, &worst.frame(), 1_000);
    assert_eq!(
        kinds(&f),
        [
            FindingKind::NewBridge,
            FindingKind::RootNotInBaseline,
            FindingKind::UnexpectedBridge,
            FindingKind::BpduOnEdgePort,
            FindingKind::FormatDeviation,
            FindingKind::OlderProtocol,
            FindingKind::InconsistentVector,
            FindingKind::TimerProblem,
            FindingKind::RootChanged,
            FindingKind::PriorityZeroRoot,
            FindingKind::TopologyChange,
            FindingKind::TopologyChangeBurst
        ]
    );
    assert_eq!(f.len(), MAX_FINDINGS_PER_FRAME);
}

/// Monitor that already knows `CORE` as root through `ACCESS`, at time 0.
fn settled(policy: &StpPolicy<'_>) -> Monitor {
    let mut m = monitor();
    feed(&mut m, policy, &Spec::rst(CORE, ACCESS).frame(), 0);
    m
}

#[test]
fn first_bpdu_is_information_only() {
    let mut m = monitor();
    let f = feed(&mut m, &StpPolicy::DEFAULT, &Spec::rst(CORE, ACCESS).frame(), 7);
    assert_eq!(kinds(&f), [FindingKind::NewBridge, FindingKind::RootLearned]);
    assert!(f.iter().all(|f| f.severity() == Severity::Info && f.at_ms() == 7));
    let f = feed(&mut m, &StpPolicy::DEFAULT, &Spec::rst(CORE, ACCESS).frame(), 2_007);
    assert!(f.is_empty());
    let tree = m.trees().next().unwrap();
    assert_eq!((tree.tree, tree.root), (TreeId::Common, Some(CORE)));
    assert_eq!(tree.designated, Some(ACCESS));
    assert_eq!((tree.root_since_ms, tree.last_bpdu_ms), (Some(7), 2_007));
    let b = m.bridges().next().unwrap();
    assert_eq!((b.id, b.source), (ACCESS, Some(SOURCE)));
    assert_eq!((b.first_seen_ms, b.last_seen_ms), (7, 2_007));
}

#[test]
fn superior_stranger_changes_the_root() {
    let mut m = settled(&StpPolicy::DEFAULT);
    let f = feed(&mut m, &StpPolicy::DEFAULT, &Spec::rst(STRANGER, STRANGER).frame(), 1_000);
    assert_eq!(
        f,
        [
            Finding::NewBridge {
                tree: TreeId::Common,
                bridge: STRANGER,
                source: Some(SOURCE),
                at_ms: 1_000
            },
            Finding::RootChanged {
                tree: TreeId::Common,
                old: CORE,
                new: STRANGER,
                root_path_cost: 0,
                sender: STRANGER,
                reason: RootChangeReason::Superior,
                at_ms: 1_000
            },
            Finding::PriorityZeroRoot {
                tree: TreeId::Common,
                root: STRANGER,
                displaced: Some(CORE),
                sender: STRANGER,
                at_ms: 1_000
            },
        ]
    );
    assert_eq!(f[2].severity(), Severity::High);
}

#[test]
fn a_listed_root_with_priority_zero_is_not_reported() {
    let roots = [ExpectedBridge::new(STRANGER.mac).with_priority(0).unwrap()];
    let policy = StpPolicy {
        expected_roots: Some(&roots),
        ..StpPolicy::DEFAULT
    };
    let f = feed(&mut monitor(), &policy, &Spec::rst(STRANGER, STRANGER).frame(), 0);
    assert_eq!(kinds(&f), [FindingKind::NewBridge, FindingKind::RootLearned]);
    let f = feed(
        &mut monitor(),
        &StpPolicy::DEFAULT,
        &Spec::rst(STRANGER, STRANGER).frame(),
        0,
    );
    assert_eq!(kinds(&f)[2..], [FindingKind::PriorityZeroRoot]);
    assert_eq!(f[2].severity(), Severity::Low);
}

#[test]
fn root_failover_seen_from_an_access_port() {
    let policy = StpPolicy {
        segment: SegmentKind::Edge {
            switch: Some(ACCESS.mac),
        },
        ..StpPolicy::DEFAULT
    };
    // The neighbour becomes root itself: 2 findings.
    let mut m = settled(&policy);
    let mut all = feed(&mut m, &policy, &Spec::rst(ACCESS, ACCESS).with_tc().frame(), 1_000);
    all.extend(feed(&mut m, &policy, &Spec::rst(ACCESS, ACCESS).with_tc().frame(), 3_000));
    all.extend(feed(&mut m, &policy, &Spec::rst(ACCESS, ACCESS).frame(), 5_000));
    assert_eq!(kinds(&all), [FindingKind::RootChanged, FindingKind::TopologyChange]);

    // The backup becomes root after a short claim of the neighbour: 3.
    let mut m = settled(&policy);
    let mut all = feed(&mut m, &policy, &Spec::rst(ACCESS, ACCESS).frame(), 1_000);
    all.extend(feed(&mut m, &policy, &Spec::rst(BACKUP, ACCESS).with_tc().frame(), 1_050));
    all.extend(feed(&mut m, &policy, &Spec::rst(BACKUP, ACCESS).with_tc().frame(), 3_050));
    assert_eq!(
        kinds(&all),
        [
            FindingKind::RootChanged,
            FindingKind::RootChanged,
            FindingKind::TopologyChange
        ]
    );
    assert!(matches!(
        all[0],
        Finding::RootChanged { old: CORE, new: ACCESS, reason: RootChangeReason::SameSender, .. }
    ));
    assert!(matches!(
        all[1],
        Finding::RootChanged { old: ACCESS, new: BACKUP, reason: RootChangeReason::Superior, .. }
    ));
    assert_eq!(m.trees().next().unwrap().root_changes, 2);
}

#[test]
fn reboot_of_the_near_switch_and_return_of_the_old_root() {
    let policy = StpPolicy::DEFAULT;
    let mut m = settled(&policy);
    let mut out = Out::new();
    m.poll(30_000, &mut out);
    let mut all: Vec<Finding> = out.iter().copied().collect();
    all.extend(feed(&mut m, &policy, &Spec::rst(ACCESS, ACCESS).frame(), 60_000));
    all.extend(feed(&mut m, &policy, &Spec::rst(CORE, ACCESS).with_tc().frame(), 62_000));
    assert_eq!(
        kinds(&all),
        [
            FindingKind::BpduSilence,
            FindingKind::RootChanged,
            FindingKind::RootChanged,
            FindingKind::TopologyChange
        ]
    );

    let mut m = monitor();
    feed(&mut m, &policy, &Spec::rst(BACKUP, ACCESS).frame(), 0);
    let f = feed(&mut m, &policy, &Spec::rst(CORE, ACCESS).with_tc().frame(), 2_000);
    assert_eq!(kinds(&f), [FindingKind::RootChanged, FindingKind::TopologyChange]);
}

#[test]
fn better_switch_plugged_into_the_segment() {
    let policy = StpPolicy::DEFAULT;
    let mut m = settled(&policy);
    let new = bridge(0x1000, 0); // same priority as CORE, smaller address
    let mut all = feed(&mut m, &policy, &Spec::rst(new, new).frame(), 1_000);
    // A last BPDU of ACCESS with the old root, then its answer as root port.
    all.extend(feed(&mut m, &policy, &Spec::rst(CORE, ACCESS).frame(), 1_010));
    let answer = Spec {
        flags: 0x38 | TC, // forwarding, learning, port role 2
        ..Spec::rst(new, ACCESS)
    };
    all.extend(feed(&mut m, &policy, &answer.frame(), 1_020));
    assert_eq!(
        kinds(&all),
        [
            FindingKind::NewBridge,
            FindingKind::RootChanged,
            FindingKind::ConflictingRoot,
            FindingKind::TopologyChange
        ]
    );
}

#[test]
fn worse_claim_is_a_conflict_until_the_information_expires() {
    let policy = StpPolicy::DEFAULT;
    let mut m = settled(&policy);
    let claim = Spec::rst(BACKUP, BACKUP).frame();
    let f = feed(&mut m, &policy, &claim, 5_999);
    assert_eq!(kinds(&f), [FindingKind::NewBridge, FindingKind::ConflictingRoot]);
    // Three hello times after the last BPDU of ACCESS.
    let f = feed(&mut m, &policy, &claim, 6_000);
    assert!(matches!(
        f[..],
        [Finding::RootChanged { old: CORE, new: BACKUP, reason: RootChangeReason::Expired, .. }]
    ));
}

#[test]
fn answers_of_root_ports_do_not_change_the_root() {
    let policy = StpPolicy::DEFAULT;
    let mut m = settled(&policy);
    let root_port = 0x38; // forwarding, learning, port role 2
    let answer = Spec {
        flags: root_port,
        ..Spec::rst(CORE, BACKUP)
    };
    let f = feed(&mut m, &policy, &answer.frame(), 1_000);
    assert_eq!(kinds(&f), [FindingKind::NewBridge]);
    // A better root in such a BPDU is ignored by a bridge, but not silent.
    let claim = Spec {
        flags: root_port,
        ..Spec::rst(STRANGER, STRANGER)
    };
    let f = feed(&mut m, &policy, &claim.frame(), 2_000);
    assert_eq!(kinds(&f), [FindingKind::NewBridge, FindingKind::ConflictingRoot]);
    assert_eq!(m.trees().next().unwrap().root, Some(CORE));
}

#[test]
fn same_root_through_another_bridge() {
    let policy = StpPolicy::DEFAULT;
    let mut m = settled(&policy);
    let better = Spec {
        cost: 4,
        ..Spec::rst(CORE, BACKUP)
    };
    let f = feed(&mut m, &policy, &better.frame(), 1_000);
    assert_eq!(
        kinds(&f),
        [FindingKind::NewBridge, FindingKind::DesignatedBridgeChanged]
    );
    assert_eq!(m.trees().next().unwrap().root_since_ms, Some(0));
    // The worse path is silent.
    assert!(feed(&mut m, &policy, &Spec::rst(CORE, ACCESS).frame(), 2_000).is_empty());
}

#[test]
fn baseline_findings_repeat_once_per_interval() {
    let roots = [ExpectedBridge::new(CORE.mac).with_priority(0x1000).unwrap()];
    let bridges = [ExpectedBridge::new(ACCESS.mac)];
    let policy = StpPolicy {
        expected_roots: Some(&roots),
        expected_bridges: Some(&bridges),
        ..StpPolicy::DEFAULT
    };
    let mut m = settled(&policy);
    assert!(feed(&mut m, &policy, &Spec::rst(CORE, ACCESS).frame(), 10).is_empty());

    let rogue = Spec::rst(BACKUP, BACKUP).frame();
    let f = feed(&mut m, &policy, &rogue, 100);
    assert_eq!(
        kinds(&f),
        [
            FindingKind::NewBridge,
            FindingKind::RootNotInBaseline,
            FindingKind::UnexpectedBridge,
            FindingKind::ConflictingRoot
        ]
    );
    assert_eq!(f.iter().map(Finding::severity).max(), Some(Severity::High));
    let before = m.stats().suppressed;
    assert!(feed(&mut m, &policy, &rogue, 200).is_empty());
    assert_eq!(m.stats().suppressed, before + 3);
    // Same content one interval after the first report. The root information
    // has expired by then, so there is a change instead of a conflict.
    let f = feed(&mut m, &policy, &rogue, 100 + HOUR);
    assert_eq!(
        kinds(&f),
        [
            FindingKind::RootNotInBaseline,
            FindingKind::UnexpectedBridge,
            FindingKind::RootChanged
        ]
    );
}

#[test]
fn empty_baseline_expects_nothing() {
    let policy = StpPolicy {
        expected_roots: Some(&[]),
        expected_bridges: Some(&[]),
        ..StpPolicy::DEFAULT
    };
    let f = feed(&mut monitor(), &policy, &Spec::rst(CORE, ACCESS).frame(), 0);
    assert!(kinds(&f).contains(&FindingKind::RootNotInBaseline));
    assert!(kinds(&f).contains(&FindingKind::UnexpectedBridge));
}

#[test]
fn known_address_with_another_priority() {
    let policy = StpPolicy::DEFAULT;
    let mut m = settled(&policy);
    let promoted = bridge(0x0000, 3);
    let f = feed(&mut m, &policy, &Spec::rst(promoted, promoted).frame(), 1_000);
    assert_eq!(
        kinds(&f),
        [
            FindingKind::BridgeIdChanged,
            FindingKind::RootChanged,
            FindingKind::PriorityZeroRoot
        ]
    );
    assert_eq!(m.bridges().count(), 1);
}

#[test]
fn edge_port_accepts_only_its_own_switch() {
    let of = |switch| StpPolicy {
        segment: SegmentKind::Edge { switch },
        ..StpPolicy::DEFAULT
    };
    let own = of(Some(ACCESS.mac));
    let frame = Spec::rst(CORE, ACCESS).frame();
    let edge = FindingKind::BpduOnEdgePort;
    assert!(!kinds(&feed(&mut monitor(), &own, &frame, 0)).contains(&edge));
    assert!(kinds(&feed(&mut monitor(), &of(None), &frame, 0)).contains(&edge));
    let foreign = Spec::rst(CORE, BACKUP).frame();
    assert!(kinds(&feed(&mut monitor(), &own, &foreign, 0)).contains(&edge));
    // A notification never leaves a switch through an edge port.
    let notification = standard_frame(&[0, 0, 0, 0x80]);
    let mut m = monitor();
    let f = feed(&mut m, &own, &notification, 0);
    assert_eq!(kinds(&f), [edge, FindingKind::TopologyChange]);
    assert!(feed(&mut m, &own, &notification, 2_000).is_empty());
}

#[test]
fn stale_information_does_not_become_root() {
    let policy = StpPolicy::DEFAULT;
    let mut m = settled(&policy);
    let mut stale = Spec::configuration(STRANGER, BACKUP);
    stale.timers[0] = 0x1400; // equal to max age
    let f = feed(&mut m, &policy, &stale.frame(), 1_000);
    assert_eq!(
        kinds(&f),
        [FindingKind::NewBridge, FindingKind::StaleInformation]
    );
    assert_eq!(m.trees().next().unwrap().root, Some(CORE));
    stale.timers[0] = 0x13FF;
    let f = feed(&mut m, &policy, &stale.frame(), 2_000);
    assert!(kinds(&f).contains(&FindingKind::RootChanged));
}

#[test]
fn timers_vector_and_protocol() {
    let policy = StpPolicy {
        expected_variant: Some(ProtocolVariant::Rstp),
        ..StpPolicy::DEFAULT
    };
    let mut old = Spec::configuration(CORE, ACCESS);
    old.timers = [0, 0x0500, 0x0200, 0x0F00]; // max age 5 s
    old.cost = 0; // but ACCESS is not the root
    let f = feed(&mut monitor(), &policy, &old.frame(), 0);
    assert_eq!(
        kinds(&f),
        [
            FindingKind::NewBridge,
            FindingKind::OlderProtocol,
            FindingKind::InconsistentVector,
            FindingKind::TimerProblem,
            FindingKind::RootLearned
        ]
    );
    assert!(matches!(
        f[2],
        Finding::InconsistentVector { issue: VectorIssue::ZeroCostFromNonRoot, .. }
    ));
    let Finding::TimerProblem { issues, .. } = f[3] else {
        panic!("{f:?}");
    };
    assert!(issues.max_age_range && issues.max_age_too_short); // 5 < 2 * (2 + 1)
    assert!(!issues.hello_time_range && !issues.max_age_too_long);
}

#[test]
fn deviations_are_reported_and_the_bpdu_still_counts() {
    let mut spec = Spec::rst(CORE, ACCESS);
    spec.version = 3; // 36 octets are too short for an MST BPDU
    let f = feed(&mut monitor(), &StpPolicy::DEFAULT, &spec.frame(), 0);
    assert_eq!(
        kinds(&f),
        [
            FindingKind::NewBridge,
            FindingKind::FormatDeviation,
            FindingKind::RootLearned
        ]
    );
    let Finding::FormatDeviation { deviations, version, .. } = f[1] else {
        panic!("{f:?}");
    };
    assert_eq!(version, 3);
    assert!(deviations.contains(Deviation::MstTooShort));
}

#[test]
fn malformed_input_is_reported_once_per_interval_and_error() {
    let policy = StpPolicy::DEFAULT;
    let mut m = monitor();
    let mut out = Out::new();
    let short = standard_frame(&[0, 0, 0, 0]);
    let error = Error::Truncated {
        needed: 35,
        available: 4,
    };
    assert_eq!(
        m.observe_frame(&policy, &short, 0, &mut out),
        Outcome::Malformed(error)
    );
    assert_eq!(
        out.iter().next(),
        Some(&Finding::Malformed {
            error,
            source: Some(SOURCE),
            at_ms: 0
        })
    );
    assert!(feed(&mut m, &policy, &short, HOUR - 1).is_empty());
    let other = standard_frame(&[0, 0, 0, 1]);
    assert_eq!(kinds(&feed(&mut m, &policy, &other, HOUR - 1)), [FindingKind::Malformed]);
    assert_eq!(kinds(&feed(&mut m, &policy, &short, HOUR)), [FindingKind::Malformed]);
    assert_eq!((m.stats().malformed, m.stats().suppressed), (4, 1));

    let mut ipv4 = ethernet(mac(0x50), None, &[0; 40]);
    ipv4[12] = 0x08;
    out.clear();
    assert_eq!(
        m.observe_frame(&policy, &ipv4, 0, &mut out),
        Outcome::NotBpdu
    );
    assert!(out.is_empty());
    assert_eq!(m.stats().ignored, 1);
}

#[test]
fn topology_change_episodes_and_burst() {
    let policy = StpPolicy::DEFAULT;
    let mut m = settled(&policy);
    let tc = Spec::rst(CORE, ACCESS).with_tc().frame();
    // Five changes, one minute apart; each announced twice.
    for minute in 1..=5_u64 {
        let f = feed(&mut m, &policy, &tc, minute * 60_000);
        let repeat = feed(&mut m, &policy, &tc, minute * 60_000 + 5_000);
        assert!(repeat.is_empty());
        if minute < 5 {
            assert_eq!(kinds(&f), [FindingKind::TopologyChange]);
        } else {
            assert_eq!(
                kinds(&f),
                [FindingKind::TopologyChange, FindingKind::TopologyChangeBurst]
            );
            assert!(matches!(f[1], Finding::TopologyChangeBurst { count: 5, .. }));
        }
    }
    // The next change inside the window does not repeat the burst.
    let f = feed(&mut m, &policy, &tc, 360_000);
    assert_eq!(kinds(&f), [FindingKind::TopologyChange]);
    assert_eq!(m.trees().next().unwrap().topology_changes, 6);
}

#[test]
fn slow_topology_changes_are_no_burst() {
    let policy = StpPolicy::DEFAULT;
    let mut m = settled(&policy);
    let tc = Spec::rst(CORE, ACCESS).with_tc().frame();
    // Four intervals of 150 s span exactly the window of 600 s.
    for i in 1..=8_u64 {
        let f = feed(&mut m, &policy, &tc, i * 150_000);
        assert_eq!(kinds(&f), [FindingKind::TopologyChange]);
    }
}

#[test]
fn endless_topology_change_is_reported() {
    let policy = StpPolicy::DEFAULT;
    let mut m = settled(&policy);
    let tc = Spec::rst(CORE, ACCESS).with_tc().frame();
    let mut persistent = Vec::new();
    for second in (0..=100_u64).step_by(2) {
        let f = feed(&mut m, &policy, &tc, second * 1_000);
        persistent.extend(
            f.into_iter()
                .filter(|f| f.kind() == FindingKind::TopologyChangePersistent),
        );
    }
    // 76 s is the first even second from 75 s on.
    assert_eq!(
        persistent,
        [Finding::TopologyChangePersistent {
            tree: TreeId::Common,
            duration_ms: 76_000,
            at_ms: 76_000
        }]
    );
}

#[test]
fn msti_records() {
    let policy = StpPolicy::DEFAULT;
    let mut m = monitor();
    let quiet = standard_frame(&mst(CORE, CORE, ACCESS, &[DESIGNATED, DESIGNATED]));
    let f = feed(&mut m, &policy, &quiet, 0);
    assert_eq!(
        kinds(&f),
        [
            FindingKind::NewBridge,
            FindingKind::RootLearned,
            FindingKind::MstiNotTracked
        ]
    );
    assert!(matches!(f[2], Finding::MstiNotTracked { count: 2, .. }));
    // A change in one instance only.
    let change = standard_frame(&mst(CORE, CORE, ACCESS, &[DESIGNATED, DESIGNATED | TC]));
    let f = feed(&mut m, &policy, &change, 2_000);
    assert!(matches!(
        f[..],
        [Finding::TopologyChange { signal: TopologyChangeSignal::MstiFlag, .. }]
    ));
}

#[test]
fn pvst_trees_are_separate() {
    let policy = StpPolicy::DEFAULT;
    let mut m = monitor();
    let body = |root: BridgeId| Spec::rst(root, root).bytes();
    let (a, b) = (bridge(0x100A, 1), bridge(0x1014, 2)); // VLAN 10 and 20
    feed(&mut m, &policy, &pvst_frame(&body(a), Some(10), Some(10)), 0);
    let f = feed(&mut m, &policy, &pvst_frame(&body(b), Some(20), Some(20)), 0);
    assert_eq!(kinds(&f), [FindingKind::NewBridge, FindingKind::RootLearned]);
    let roots: Vec<_> = m.trees().map(|t| (t.tree, t.root)).collect();
    assert_eq!(
        roots,
        [(TreeId::Vlan(10), Some(a)), (TreeId::Vlan(20), Some(b))]
    );
}

#[test]
fn full_bridge_table_is_reported_and_keeps_live_entries() {
    let policy = StpPolicy::DEFAULT;
    let mut m: StpMonitor<1, 1> = StpMonitor::new(StpMonitorConfig::DEFAULT);
    feed(&mut m, &policy, &Spec::rst(CORE, ACCESS).frame(), 0);
    let second = Spec::rst(CORE, BACKUP).frame();
    let f = feed(&mut m, &policy, &second, 1_000);
    // BACKUP also has the better identifier at the same cost.
    assert_eq!(
        kinds(&f),
        [
            FindingKind::CapacityExceeded,
            FindingKind::DesignatedBridgeChanged
        ]
    );
    assert!(matches!(
        f[0],
        Finding::CapacityExceeded { table: Table::Bridges, bridge: Some(BACKUP), .. }
    ));
    assert!(feed(&mut m, &policy, &second, 2_000).is_empty());
    assert_eq!(m.stats().untracked, 2);
    assert_eq!(m.bridges().map(|b| b.id).collect::<Vec<_>>(), [ACCESS]);
    // After a day of silence the entry may be reused.
    let f = feed(&mut m, &policy, &second, 86_400_000);
    assert_eq!(kinds(&f), [FindingKind::NewBridge]);
    assert_eq!(m.stats().reused, 1);
}

#[test]
fn untracked_bridge_is_still_checked() {
    let policy = StpPolicy {
        expected_bridges: Some(&[]),
        ..StpPolicy::DEFAULT
    };
    let mut m: StpMonitor<0, 0> = StpMonitor::new(StpMonitorConfig::DEFAULT);
    let frame = Spec::rst(CORE, ACCESS).frame();
    let f = feed(&mut m, &policy, &frame, 0);
    assert_eq!(
        kinds(&f),
        [
            FindingKind::CapacityExceeded,
            FindingKind::CapacityExceeded,
            FindingKind::UnexpectedBridge
        ]
    );
    assert!(matches!(
        f[0],
        Finding::CapacityExceeded { table: Table::Trees, .. }
    ));
    // Without an entry there is no suppression.
    let f = feed(&mut m, &policy, &frame, 2_000);
    assert_eq!(kinds(&f), [FindingKind::UnexpectedBridge]);
}

#[test]
fn dropped_findings_are_tried_again() {
    let policy = StpPolicy {
        expected_bridges: Some(&[]),
        ..StpPolicy::DEFAULT
    };
    let mut m = monitor();
    let frame = Spec::rst(CORE, ACCESS).frame();
    let mut none: Findings<0> = Findings::new();
    m.observe_frame(&policy, &frame, 0, &mut none);
    assert_eq!(none.dropped(), 3); // new bridge, unexpected bridge, root
    let f = feed(&mut m, &policy, &frame, 2_000);
    assert_eq!(kinds(&f), [FindingKind::UnexpectedBridge]);
}

#[test]
fn silence_is_reported_once_and_ends_with_the_next_bpdu() {
    let policy = StpPolicy::DEFAULT;
    let mut m = settled(&policy);
    let mut out = Out::new();
    m.poll(29_999, &mut out);
    assert!(out.is_empty());
    m.poll(30_000, &mut out);
    m.poll(31_000, &mut out);
    assert_eq!(out.count_kind(FindingKind::BpduSilence), 1);
    assert_eq!(out.len(), 1);
    assert!(feed(&mut m, &policy, &Spec::rst(CORE, ACCESS).frame(), 40_000).is_empty());
    out.clear();
    m.poll(70_000, &mut out);
    assert_eq!(out.len(), 1);
}

#[test]
fn clock_going_backwards_does_not_hide_findings() {
    let policy = StpPolicy {
        expected_bridges: Some(&[]),
        ..StpPolicy::DEFAULT
    };
    let mut m = monitor();
    let frame = Spec::rst(CORE, ACCESS).with_tc().frame();
    feed(&mut m, &policy, &frame, 1_000_000);
    let f = feed(&mut m, &policy, &frame, 10);
    assert_eq!(
        kinds(&f),
        [FindingKind::UnexpectedBridge, FindingKind::TopologyChange]
    );
}

#[test]
fn clock_going_backwards_restarts_ageing_and_silence() {
    let policy = StpPolicy::DEFAULT;
    let mut m = monitor();
    feed(&mut m, &policy, &Spec::rst(CORE, ACCESS).frame(), 1_000_000);
    let claim = Spec::rst(BACKUP, BACKUP).frame();
    let f = feed(&mut m, &policy, &claim, 10);
    assert_eq!(kinds(&f), [FindingKind::NewBridge, FindingKind::ConflictingRoot]);
    // Three hello times after the step, not after 1_006_000 ms.
    let f = feed(&mut m, &policy, &claim, 6_010);
    assert_eq!(kinds(&f), [FindingKind::RootChanged]);

    let mut m = monitor();
    feed(&mut m, &policy, &Spec::rst(CORE, ACCESS).frame(), 1_000_000);
    let mut out = Out::new();
    m.poll(10, &mut out);
    m.poll(30_009, &mut out);
    assert!(out.is_empty());
    m.poll(30_010, &mut out);
    assert_eq!(out.count_kind(FindingKind::BpduSilence), 1);
}

#[test]
fn bpdu_without_frame() {
    let mut m = monitor();
    let mut out = Out::new();
    let bytes = Spec::rst(CORE, ACCESS).bytes();
    let outcome = m.observe_bpdu(
        &StpPolicy::DEFAULT,
        &bytes,
        TreeId::Vlan(7),
        None,
        0,
        &mut out,
    );
    assert_eq!(
        outcome,
        Outcome::Observed {
            tree: TreeId::Vlan(7),
            kind: BpduKind::Rst
        }
    );
    assert_eq!(m.bridges().next().unwrap().source, None);
    let outcome = m.observe_bpdu(&StpPolicy::DEFAULT, &[], TreeId::Common, None, 0, &mut out);
    assert!(matches!(outcome, Outcome::Malformed(Error::Truncated { .. })));
}
