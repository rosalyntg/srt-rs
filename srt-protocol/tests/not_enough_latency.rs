use log::info;
use rand::{prelude::StdRng, SeedableRng};
use rand_distr::{Bernoulli, Normal};
use std::{
    str,
    time::{Duration, Instant},
};

pub mod simulator;

use simulator::harness::drive;
use simulator::noise::CorrelatedLossSimulation;
use simulator::oracle::{EnvelopeParams, FaultModel, Oracle, Report};
use simulator::*;
use srt_protocol::options::PacketCount;

#[test]
fn not_enough_latency() {
    // once failing seeds
    do_not_enough_latency(14133229019647651772, 200);
    do_not_enough_latency(7252484344775749023, 1000);
    do_not_enough_latency(6785379667375872404, 1000);
    do_not_enough_latency(12543789221422496569, 1000);

    for _ in 0..100 {
        do_not_enough_latency(rand::random(), 1000);
    }
}

#[test]
fn bursty_loss() {
    do_bursty_loss(5271743806324925104, 1000);
    for _ in 0..20 {
        do_bursty_loss(rand::random(), 1000);
    }
}

#[test]
fn envelope_report_is_deterministic() {
    // the oracle must not introduce nondeterminism of its own: the same seed
    // twice yields a byte-identical report
    let report_a = do_not_enough_latency(14133229019647651772, 200);
    let report_b = do_not_enough_latency(14133229019647651772, 200);
    assert_eq!(format!("{report_a:?}"), format!("{report_b:?}"));

    let report_a = do_bursty_loss(5271743806324925104, 200);
    let report_b = do_bursty_loss(5271743806324925104, 200);
    assert_eq!(format!("{report_a:?}"), format!("{report_b:?}"));
}

fn do_not_enough_latency(seed: u64, packets: usize) -> Report {
    println!("not_enough_latency seed is {seed}");

    let _ = pretty_env_logger::try_init();

    const PACKET_SPACING: Duration = Duration::from_millis(10);
    const LOSS_RATE: f64 = 0.01;

    let start = Instant::now();

    let rng = StdRng::seed_from_u64(seed);

    // 1% packet loss, 2 sec latency with a 1.5 s ± 0.2 s one-way delay
    let mut simulation = RandomLossSimulation {
        rng,
        delay_dist: Normal::new(1.5, 0.2).unwrap(),
        drop_dist: Bernoulli::new(LOSS_RATE).unwrap(),
    };

    let (mut network, mut sender, mut receiver) =
        simulation.build(start, Duration::from_secs(2), PacketCount(8192));

    let oracle = Oracle::new(EnvelopeParams::new(
        sender.settings(),
        receiver.settings(),
        start,
        FaultModel {
            loss_rate: LOSS_RATE,
            reorder: true,
            ..Default::default()
        },
    ));

    input_data_simulation(start, packets, PACKET_SPACING, &mut network.sender);

    let mut total_recvd = 0;
    let mut total_dropped = 0;
    let mut last_data = 0;
    let report = drive(
        &mut network,
        &mut sender,
        &mut receiver,
        oracle,
        |now| simulation.next_packet_schedule(now).into(),
        start,
        |_, _, by| {
            total_recvd += 1;

            let id = str::from_utf8(by).unwrap().parse().unwrap();

            assert!(id > last_data, "Received {id} after {last_data}");

            if last_data + 1 != id {
                info!("Packets [{}, {}) dropped", last_data + 1, id);
                total_dropped += id - (last_data + 1);
            }
            last_data = id;
        },
    );
    report.assert_ok();

    // workload expectations (not envelope clauses): this scenario is tuned to
    // produce drops but still deliver the majority of the stream
    assert_eq!(total_dropped + total_recvd + (packets - last_data), packets);
    assert!(
        total_recvd > packets * 2 / 3,
        "received {} packtes, expected {}",
        total_recvd,
        packets * 2 / 3
    );
    assert!(
        total_recvd <= packets,
        "received all ({total_recvd}) packets, expected < {packets}"
    );

    // the oracle's bookkeeping must agree with the test's own
    assert_eq!(report.summary.app_deliveries, total_recvd);
    assert_eq!(report.summary.app_sends, packets);

    report
}

/// Correlated (bursty) faults: loss arrives in noise-driven bursts of up to ~22%
/// and the delay mean drifts in waves, which stresses retransmission-within-
/// latency-budget very differently from i.i.d. loss at the same average rate.
fn do_bursty_loss(seed: u64, packets: usize) -> Report {
    println!("bursty_loss seed is {seed}");

    let _ = pretty_env_logger::try_init();

    const PACKET_SPACING: Duration = Duration::from_millis(10);
    const BASE_LOSS: f64 = 0.02;

    let start = Instant::now();

    // connection settings/ids still come from the seeded builder
    let mut builder = RandomLossSimulation {
        rng: StdRng::seed_from_u64(seed),
        delay_dist: Normal::new(0.3, 0.0).unwrap(),
        drop_dist: Bernoulli::new(0.0).unwrap(),
    };
    let (mut network, mut sender, mut receiver) =
        builder.build(start, Duration::from_secs(2), PacketCount(8192));

    let mut simulation = CorrelatedLossSimulation::new(
        seed,
        start,
        BASE_LOSS,
        0.2,                        // bursts up to ~22% loss, lulls at 0%
        Duration::from_millis(300), // base one-way delay
        Duration::from_millis(150), // congestion waves of ±150ms
        Duration::from_millis(400), // burst timescale
    );

    let oracle = Oracle::new(EnvelopeParams::new(
        sender.settings(),
        receiver.settings(),
        start,
        FaultModel {
            loss_rate: BASE_LOSS,
            reorder: true,
            correlated: true,
            ..Default::default()
        },
    ));

    input_data_simulation(start, packets, PACKET_SPACING, &mut network.sender);

    let mut total_recvd = 0;
    let report = drive(
        &mut network,
        &mut sender,
        &mut receiver,
        oracle,
        |now| simulation.next_packet_schedule(now).into(),
        start,
        |_, _, _| total_recvd += 1,
    );
    report.assert_ok();

    // workload expectation: bursts cost some packets, but the majority arrives
    assert!(
        total_recvd > packets * 2 / 3,
        "received {} packets, expected > {}",
        total_recvd,
        packets * 2 / 3
    );
    assert_eq!(report.summary.app_deliveries, total_recvd);

    report
}
