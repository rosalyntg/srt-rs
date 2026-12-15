//! Long-uptime deterministic simulation: >71.6 minutes of VIRTUAL time, so the
//! 32-bit timestamp space wraps mid-stream while the receiver's drift gate is
//! held closed by sustained jitter.
//!
//! This is the regression test for TimeBase wrap-reference starvation: the
//! receiver's remote clock re-anchors its circular-mapping reference only at
//! completed drift windows, and used to do so only when the window passed the
//! 5ms-stddev gate. A link whose jitter keeps every window above the gate then
//! never re-anchored, and ~35.8 minutes after the anchor `instant_from` began
//! misinterpreting current timestamps by a full wrap (~71.6 minutes) — TSBPD
//! chaos, caught here by the envelope's LAT clauses.
//!
//! `timestamp_rollover.rs` is the complementary test: it exercises the wrap by
//! STARTING near it with a healthy clock; this file reaches the wrap through
//! accumulated uptime with a starved gate.

use std::{
    str,
    time::{Duration, Instant},
};

use rand::{distributions::Bernoulli, prelude::StdRng, SeedableRng};
use rand_distr::Normal;
use srt_protocol::options::*;

pub mod simulator;

use simulator::harness::drive;
use simulator::oracle::{EnvelopeParams, FaultModel, Oracle, Report};
use simulator::*;

#[test]
fn long_uptime_sustained_jitter() {
    let _ = pretty_env_logger::try_init();

    // once failing (pre-fix, any seed fails): kept as pinned regressions
    do_long_uptime(4242424242, 22_500);
    do_long_uptime(rand::random(), 22_500);
}

fn do_long_uptime(seed: u64, count: usize) -> Report {
    println!("long_uptime seed is {seed}");

    // one packet per 200ms for 75 minutes of virtual time: the timestamp
    // space wraps at ~71.6 minutes
    const PACKET_SPACING: Duration = Duration::from_millis(200);
    const DROP_RATE: f64 = 0.01;

    // delay jitter chosen so every 1000-sample drift window has a stddev
    // far above the receiver's 5ms re-anchor gate
    let delay_mean = Duration::from_millis(50);
    let delay_stdev = Duration::from_millis(11);

    let start = Instant::now();

    let mut simulation = RandomLossSimulation {
        rng: StdRng::seed_from_u64(seed),
        delay_dist: Normal::new(delay_mean.as_secs_f64(), delay_stdev.as_secs_f64()).unwrap(),
        drop_dist: Bernoulli::new(DROP_RATE).unwrap(),
    };
    let (mut network, mut sender, mut receiver) =
        simulation.build(start, Duration::from_secs(1), PacketCount(8192));

    let oracle = Oracle::new(EnvelopeParams::new(
        sender.settings(),
        receiver.settings(),
        start,
        FaultModel {
            loss_rate: DROP_RATE,
            reorder: true,
            ..Default::default()
        },
    ));

    input_data_simulation(start, count, PACKET_SPACING, &mut network.sender);

    let mut received = 0usize;
    let mut last_data = 0i32;
    let report = drive(
        &mut network,
        &mut sender,
        &mut receiver,
        oracle,
        |now| simulation.next_packet_schedule(now).into(),
        start,
        |_, _, payload| {
            received += 1;
            let actual: i32 = str::from_utf8(&payload[..]).unwrap().parse().unwrap();
            assert!(actual > last_data, "received {actual} after {last_data}");
            last_data = actual;
        },
    );
    // the envelope's LAT clauses are the real assertion: a starved wrap
    // reference makes release times jump by ~71.6 minutes mid-stream
    report.assert_ok();

    // workload expectations: 1% i.i.d. loss at 1s latency is almost entirely
    // recoverable, across the whole 75 minutes
    assert!(
        received > count * 99 / 100,
        "received {received} of {count} packets"
    );
    assert_eq!(report.summary.app_deliveries, received);
    assert_eq!(report.summary.app_sends, count);

    report
}
