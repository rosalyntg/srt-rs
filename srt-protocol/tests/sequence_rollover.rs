//! Data-phase simulation across the 2^31 sequence-number wrap.
//!
//! `timestamp_rollover.rs` covers the *timestamp* wrap; nothing exercised the
//! *sequence-number* wrap, where the receive buffer's window straddles the
//! 2^31 boundary. The regression this guards: `clamped_index_for_seqno` used a
//! raw (non-modular) `saturating_sub`, so wrap-crossing DropRequests silently
//! mis-indexed — found by the Kani assessment, invisible to every existing
//! test because full-lifecycle's random initial sequence numbers land within
//! one window of the wrap only ~once per 10^6 runs.
//!
//! Each run pins `init_seq_num` so the stream crosses the wrap mid-flight and
//! checks the full envelope oracle, not just packet counts.

pub mod simulator;

use std::{
    str,
    time::{Duration, Instant},
};

use rand::{distributions::Bernoulli, prelude::StdRng, SeedableRng};
use rand_distr::Normal;
use srt_protocol::options::PacketCount;
use srt_protocol::packet::SeqNumber;

use simulator::harness::drive;
use simulator::oracle::{EnvelopeParams, FaultModel, Oracle};
use simulator::*;

/// An initial sequence number `half` packets below the 2^31 wrap, so a stream
/// of `2 * half` packets crosses the boundary at its midpoint.
fn init_seq_crossing_wrap(half: u32) -> SeqNumber {
    SeqNumber::new_truncate(SeqNumber::MAX - half)
}

#[test]
fn sequence_rollover_lossless() {
    let _ = pretty_env_logger::try_init();

    const COUNT: usize = 1_000;
    let start = Instant::now();

    // constant delay (zero jitter): COMP-3 treats any 0-loss run as lossless
    // and forbids every drop, so reorder-induced spurious NAK/retransmit/drop
    // must not occur — a genuinely fault-free stream across the wrap
    let mut simulation = RandomLossSimulation {
        rng: StdRng::seed_from_u64(0x00AD_D00D),
        delay_dist: Normal::new(20e-3, 0.0).unwrap(),
        drop_dist: Bernoulli::new(0.0).unwrap(),
    };
    let (mut network, mut sender, mut receiver) = simulation.build_with_init_seq(
        start,
        Duration::from_secs(1),
        PacketCount(8192),
        init_seq_crossing_wrap(COUNT as u32 / 2),
    );

    // lossless ⇒ COMP-3 demands exact in-order delivery, here across the wrap
    let oracle = Oracle::new(EnvelopeParams::new(
        sender.settings(),
        receiver.settings(),
        start,
        FaultModel::default(),
    ));

    input_data_simulation(start, COUNT, Duration::from_millis(1), &mut network.sender);

    let mut received = 0;
    let mut last = 0i64;
    let report = drive(
        &mut network,
        &mut sender,
        &mut receiver,
        oracle,
        |now| simulation.next_packet_schedule(now).into(),
        start,
        |_, _, payload| {
            let id: i64 = str::from_utf8(payload).unwrap().parse().unwrap();
            if received > 0 {
                assert_eq!(id, last + 1, "out-of-order or gap across the wrap");
            }
            last = id;
            received += 1;
        },
    );
    report.assert_ok();

    assert_eq!(received, COUNT, "lossless run must deliver every packet");
    assert_eq!(report.summary.app_sends, COUNT);
    assert_eq!(report.summary.app_deliveries, COUNT);
}

#[test]
fn sequence_rollover_lossy() {
    // a few pinned seeds plus randoms; the envelope must hold across the wrap
    // under loss heavy enough to force retransmission and sender DropRequests
    do_lossy_rollover(0x5EED_0001, 1_000);
    do_lossy_rollover(0x5EED_0002, 1_000);
    for _ in 0..8 {
        do_lossy_rollover(rand::random(), 1_000);
    }
}

fn do_lossy_rollover(seed: u64, count: usize) {
    println!("sequence_rollover_lossy seed is {seed}");
    let _ = pretty_env_logger::try_init();

    const LOSS_RATE: f64 = 0.02;
    let start = Instant::now();

    // 2 s latency with a 1.5 s ± 0.2 s one-way delay: deep enough that some
    // losses miss the window and the sender issues too-late DropRequests —
    // which here straddle the 2^31 boundary
    let mut simulation = RandomLossSimulation {
        rng: StdRng::seed_from_u64(seed),
        delay_dist: Normal::new(1.5, 0.2).unwrap(),
        drop_dist: Bernoulli::new(LOSS_RATE).unwrap(),
    };
    let (mut network, mut sender, mut receiver) = simulation.build_with_init_seq(
        start,
        Duration::from_secs(2),
        PacketCount(8192),
        init_seq_crossing_wrap(count as u32 / 2),
    );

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

    input_data_simulation(start, count, Duration::from_millis(10), &mut network.sender);

    let mut received = 0;
    let mut last = 0i64;
    let report = drive(
        &mut network,
        &mut sender,
        &mut receiver,
        oracle,
        |now| simulation.next_packet_schedule(now).into(),
        start,
        |_, _, payload| {
            let id: i64 = str::from_utf8(payload).unwrap().parse().unwrap();
            // ordering must hold even where the stream crosses the wrap
            assert!(
                id > last,
                "received {id} after {last} (ordering broke at wrap)"
            );
            last = id;
            received += 1;
        },
    );
    report.assert_ok();

    // workload expectation: the majority arrives, but this config is tuned to
    // drop some (so the wrap-crossing DropRequest path is exercised)
    assert!(
        received > count * 2 / 3,
        "received {received}, expected > {}",
        count * 2 / 3
    );
    assert_eq!(report.summary.app_sends, count);
    assert_eq!(report.summary.app_deliveries, received);
}
