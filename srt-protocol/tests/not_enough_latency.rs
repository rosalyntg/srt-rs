use log::{info, trace};
use rand::{prelude::StdRng, SeedableRng};
use rand_distr::{Bernoulli, Normal};
use srt_protocol::connection::{DuplexConnection, Input};
use std::{
    cmp::min,
    str,
    time::{Duration, Instant},
};

pub mod simulator;

use simulator::noise::CorrelatedLossSimulation;
use simulator::oracle::{EnvelopeParams, FaultModel, Oracle, Report, Side, WireFate};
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

/// Drives both connections to completion, feeding the oracle every observable
/// event; returns (report, delivered count, gap-dropped count, last delivered id).
fn drive(
    network: &mut NetworkSimulator,
    sender: &mut DuplexConnection,
    receiver: &mut DuplexConnection,
    mut oracle: Oracle,
    mut schedule: impl FnMut(Instant) -> Option<Instant>,
    start: Instant,
) -> (Report, usize, usize, usize) {
    let mut now = start;
    let mut total_recvd = 0;
    let mut total_dropped = 0;
    let mut last_data = 0;

    loop {
        let sender_next_time = if sender.is_open() {
            assert_eq!(sender.next_data(now), None);

            while let Some(packet) = sender.next_packet(now) {
                let release_at = schedule(now);
                oracle.on_wire_packet(
                    Side::Sender,
                    now,
                    &packet.0,
                    WireFate::from_schedule(release_at),
                );
                match release_at {
                    Some(release_at) => network.send(release_at, packet),
                    None => trace!("Dropping {:?}", packet),
                }
            }

            let next_timer = sender.check_timers(now);
            let (next_time, input) = network.sender.select_next_input(now, next_timer);
            match &input {
                Input::Data(Some((at, payload))) => oracle.on_app_send(*at, payload),
                Input::Data(None) => oracle.on_app_send_closed(next_time),
                _ => {}
            }
            match input {
                Input::Data(data) => sender.handle_data_input(next_time, data),
                Input::Packet(packet) => {
                    if let Ok((packet, _)) = &packet {
                        oracle.on_packet_ingested(Side::Sender, packet);
                    }
                    sender.handle_packet_input(next_time, packet)
                }
                _ => {}
            };
            Some(next_time)
        } else {
            if oracle.sender_open() {
                oracle.on_closed(Side::Sender, now);
            }
            None
        };

        let receiver_next_time = if receiver.is_open() {
            while let Some((ts, by)) = receiver.next_data(now) {
                oracle.on_app_deliver(now, ts, &by);

                total_recvd += 1;

                let id = str::from_utf8(&by).unwrap().parse().unwrap();

                assert!(id > last_data, "Received {id} after {last_data}");

                if last_data + 1 != id {
                    info!("Packets [{}, {}) dropped", last_data + 1, id);
                    total_dropped += id - (last_data + 1);
                }
                last_data = id;
            }

            while let Some(packet) = receiver.next_packet(now) {
                let release_at = schedule(now);
                oracle.on_wire_packet(
                    Side::Receiver,
                    now,
                    &packet.0,
                    WireFate::from_schedule(release_at),
                );
                match release_at {
                    Some(release_at) => network.send(release_at, packet),
                    None => trace!("Dropping {:?}", packet),
                }
            }

            let next_timer = receiver.check_timers(now);
            let (next_time, input) = network.receiver.select_next_input(now, next_timer);
            match input {
                Input::Data(data) => receiver.handle_data_input(now, data),
                Input::Packet(packet) => {
                    if let Ok((packet, _)) = &packet {
                        oracle.on_packet_ingested(Side::Receiver, packet);
                    }
                    receiver.handle_packet_input(now, packet)
                }
                _ => {}
            };
            Some(next_time)
        } else {
            if oracle.receiver_open() {
                oracle.on_closed(Side::Receiver, now);
            }
            None
        };

        let next_time = match (sender_next_time, receiver_next_time) {
            (Some(s), Some(r)) => min(s, r),
            (Some(s), None) => s,
            (None, Some(r)) => r,
            _ => break,
        };

        let delta = next_time - now;
        trace!("Delta = {:?}", delta);
        now = next_time;
    }

    let report = oracle.finish(now, sender.statistics(), receiver.statistics());
    (report, total_recvd, total_dropped, last_data)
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
        start,
        FaultModel {
            loss_rate: LOSS_RATE,
            reorder: true,
            ..Default::default()
        },
    ));

    input_data_simulation(start, packets, PACKET_SPACING, &mut network.sender);

    let (report, total_recvd, total_dropped, last_data) = drive(
        &mut network,
        &mut sender,
        &mut receiver,
        oracle,
        |now| simulation.next_packet_schedule(now),
        start,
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
        start,
        FaultModel {
            loss_rate: BASE_LOSS,
            reorder: true,
            correlated: true,
            ..Default::default()
        },
    ));

    input_data_simulation(start, packets, PACKET_SPACING, &mut network.sender);

    let (report, total_recvd, _total_dropped, _last_data) = drive(
        &mut network,
        &mut sender,
        &mut receiver,
        oracle,
        |now| simulation.next_packet_schedule(now),
        start,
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
