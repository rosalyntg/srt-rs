//! SRTO_RETRANSMITALGO end-to-end: the same seeded run executed under both
//! algorithms must deliver the same stream while the efficient algorithm
//! emits strictly fewer retransmissions.
//!
//! The scenario is chosen to exercise the redundancy the gate exists to
//! remove: duplicated NAK packets (the network duplicates 25% of packets, so
//! a loss report regularly arrives twice within milliseconds). With the
//! aggressive algorithm the second copy re-adds the sequence to the loss list
//! and triggers a second retransmission of a packet whose first
//! retransmission is still in flight; the efficient algorithm's
//! `SRTT − 4·RTTVar` window swallows it. Periodic NAK re-reports, by
//! contrast, are naturally paced at `k × RTT` (k ≥ 2) — beyond the window —
//! which is why duplication, not plain loss, is the demonstrative fault.
//!
//! The fabricated fixture's default `peer_flags` deliberately models a peer
//! that did not advertise NAKREPORT (keeping legacy suites pinned to
//! aggressive-equivalent behavior), so this test opts in explicitly — the
//! real-handshake suites (full_lifecycle) negotiate the flag genuinely and
//! exercise the efficient default there.

use std::time::{Duration, Instant};

use rand::{distributions::Bernoulli, prelude::StdRng, SeedableRng};
use rand_distr::Normal;

use srt_protocol::options::PacketCount;
use srt_protocol::packet::SrtShakeFlags;

pub mod simulator;

use simulator::harness::{drive, FaultInjector};
use simulator::oracle::{report::Summary, EnvelopeParams, FaultModel, Oracle};
use simulator::*;

#[test]
fn efficient_retransmission_sends_less_and_delivers_the_same() {
    let _ = pretty_env_logger::try_init();

    let seed = 314159265358979;
    let aggressive = do_run(seed, 5_000, true);
    let efficient = do_run(seed, 5_000, false);

    println!(
        "aggressive: {} retransmits, {} delivered; efficient: {} retransmits, {} delivered",
        aggressive.retransmits_emitted,
        aggressive.app_deliveries,
        efficient.retransmits_emitted,
        efficient.app_deliveries,
    );

    // the whole point of the option: same delivered stream, less overhead
    assert_eq!(efficient.app_deliveries, aggressive.app_deliveries);
    assert_eq!(efficient.app_sends, aggressive.app_sends);
    assert!(
        efficient.retransmits_emitted < aggressive.retransmits_emitted,
        "efficient ({}) must retransmit strictly less than aggressive ({})",
        efficient.retransmits_emitted,
        aggressive.retransmits_emitted,
    );
}

fn do_run(seed: u64, count: usize, intensive_retransmission: bool) -> Summary {
    const PACKET_SPACING: Duration = Duration::from_millis(1);
    const DROP_RATE: f64 = 0.04;
    const DUPLICATION_RATE: f64 = 0.25;

    let start = Instant::now();

    let mut simulation = RandomLossSimulation {
        rng: StdRng::seed_from_u64(seed),
        delay_dist: Normal::new(20e-3, 4e-3).unwrap(),
        drop_dist: Bernoulli::new(DROP_RATE).unwrap(),
    };
    let (mut network, mut sender, mut receiver) = simulation.build_with_settings(
        start,
        Duration::from_secs(1),
        PacketCount(8192),
        |settings| {
            settings.intensive_retransmission = intensive_retransmission;
            // the gate requires the peer's periodic-NAK-report capability
            settings.peer_flags |= SrtShakeFlags::NAKREPORT;
        },
    );

    let oracle = Oracle::new(EnvelopeParams::new(
        sender.settings(),
        receiver.settings(),
        start,
        FaultModel {
            loss_rate: DROP_RATE,
            reorder: true,
            duplication: true,
            ..Default::default()
        },
    ));

    let mut injector = FaultInjector::new(
        seed,
        |now| simulation.next_packet_schedule(now),
        DUPLICATION_RATE,
        0.0,
    );

    input_data_simulation(start, count, PACKET_SPACING, &mut network.sender);

    let report = drive(
        &mut network,
        &mut sender,
        &mut receiver,
        oracle,
        |now| injector.fate(now),
        start,
        |_, _, _| {},
    );
    report.assert_ok();
    report.summary
}
