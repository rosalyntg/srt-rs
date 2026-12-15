// lossy tests based on protocol to be fully deterministic

use std::collections::VecDeque;
use std::{
    str,
    time::{Duration, Instant},
};

use log::info;
use rand::{distributions::Bernoulli, prelude::StdRng, SeedableRng};
use rand_distr::Normal;
use srt_protocol::options::*;

pub mod simulator;

use simulator::harness::drive;
use simulator::oracle::{EnvelopeParams, FaultModel, Oracle};
use simulator::*;

#[test]
fn lossy_deterministic() {
    let _ = pretty_env_logger::try_init();

    let once_failing_seeds = [
        (13858442656353620955, 10_000),
        (3330590297113083014, 10_000),
        (11174431011217123256, 10_000),
        (7843866891970470107, 10_000),
        (940980453060602806, 10_000),
        (10550053401338237831, 10_000),
        (9602806002654919948, 10_000),
        (11134687271549837280, 10_000),
        (10210281456068034833, 10_000),
    ];
    for &(s, size) in &once_failing_seeds {
        do_lossy_test(s, size);
    }

    for _ in 0..10 {
        let seed = rand::random();
        do_lossy_test(seed, 10_000);
    }
}

fn do_lossy_test(seed: u64, count: usize) {
    info!("Seed is: {}, count is: {}", seed, count);

    const PACKET_SPACING: Duration = Duration::from_millis(1);
    const DROP_RATE: f64 = 0.06;
    let delay_mean = Duration::from_secs_f64(20e-3);
    let delay_stdev = Duration::from_secs_f64(4e-3);

    let start = Instant::now();

    let mut simulation = RandomLossSimulation {
        rng: StdRng::seed_from_u64(seed),
        delay_dist: Normal::new(delay_mean.as_secs_f64(), delay_stdev.as_secs_f64()).unwrap(),
        drop_dist: Bernoulli::new(DROP_RATE).unwrap(),
    };
    let (mut network, mut sender, mut receiver) =
        simulation.build(start, Duration::from_secs(1), PacketCount(8192));

    // the envelope replaces this test's old inline latency-window assertion
    // (700ms..1300ms at 1s latency): LAT-1 enforces the hard floor and LAT-2
    // collects soft breaches of the +300ms ceiling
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

    let mut next_data = 0i32;
    let mut dropped = 0i32;
    let mut received = 0i32;
    let report = drive(
        &mut network,
        &mut sender,
        &mut receiver,
        oracle,
        |now| simulation.next_packet_schedule(now).into(),
        start,
        |_, _, payload| {
            let actual: i32 = str::from_utf8(&payload[..]).unwrap().parse().unwrap();
            dropped += actual - next_data;
            next_data = actual + 1;
            received += 1;
        },
    );
    report.assert_ok();

    info!("Received: {}", received);

    // workload expectations: 6% i.i.d. loss at 1s latency is almost entirely
    // recoverable
    assert_ne!(received, 0);
    assert!(dropped < 15, "Expected less than 15 drops, got {dropped}");
    assert_eq!(report.summary.app_deliveries, received as usize);
    assert_eq!(report.summary.app_sends, count);
}

#[test]
fn high_bandwidth_deterministic() {
    let _ = pretty_env_logger::try_init();

    // once failing
    do_high_bandwidth_deterministic(13087270514753106960, 100_000);

    for _ in 0..5 {
        do_high_bandwidth_deterministic(rand::random(), 100_000);
    }
}

fn do_high_bandwidth_deterministic(seed: u64, count: usize) {
    println!("Seed is: {seed}, count is: {count}");

    let start = Instant::now();

    let delay_mean = Duration::from_millis(10);
    let delay_stdev = Duration::from_millis(1);
    let drop_rate = 0.005;

    let bandwidth = DataRate(50_000_000); // bytes/second
    let bandwidth_mbps = bandwidth.as_mbps_f64(); // MB/second
    let packet_size = PacketSize(1316); // bytes/packet. Note that packets are not actually this large, but packet size does not affect non-realtime tests like this
    let packet_spacing = PacketPeriod::try_from(bandwidth, packet_size).unwrap(); // s/packet

    let latency = Duration::from_secs(1);
    let latency_packet_count: PacketCount = PacketCount::for_time_window(latency, packet_spacing);
    // double to be safe
    let recv_buffer_size = (latency_packet_count * packet_size) * 2;

    let mut simulation = RandomLossSimulation {
        rng: StdRng::seed_from_u64(seed),
        delay_dist: Normal::new(delay_mean.as_secs_f64(), delay_stdev.as_secs_f64()).unwrap(),
        drop_dist: Bernoulli::new(drop_rate).unwrap(),
    };
    let (mut network, mut sender, mut receiver) =
        simulation.build(start, latency, recv_buffer_size / packet_size);

    let oracle = Oracle::new(EnvelopeParams::new(
        sender.settings(),
        receiver.settings(),
        start,
        FaultModel {
            loss_rate: drop_rate,
            reorder: true,
            ..Default::default()
        },
    ));

    input_data_simulation(start, count, packet_spacing, &mut network.sender);

    let window_size = Duration::from_secs(1);
    let startup_packets = 50_000;

    let mut window = VecDeque::new();
    let mut bytes_received = 0;
    let mut packets_received = 0;
    let mut last_packet = None;
    let report = drive(
        &mut network,
        &mut sender,
        &mut receiver,
        oracle,
        |now| simulation.next_packet_schedule(now).into(),
        start,
        |_, ts, payload| {
            bytes_received += packet_size.0;
            window.push_back((ts, packet_size.0));
            packets_received += 1;

            while let Some((a, bytes)) = window.front() {
                if ts - *a > window_size {
                    bytes_received -= *bytes;
                    window.pop_front();
                } else {
                    break;
                }
            }

            let rate_mbps = bytes_received as f64 / 1024. / 1024.;

            if packets_received >= startup_packets {
                assert!(
                    rate_mbps > bandwidth_mbps * 0.9,
                    "Rate was {}, expected at least {}",
                    rate_mbps,
                    bandwidth_mbps * 0.9
                );
                assert!(
                    rate_mbps < bandwidth_mbps * 1.1,
                    "Rate was {}, expected less than {}",
                    rate_mbps,
                    bandwidth_mbps * 1.1
                );
            }

            // make sure no loss
            let actual: i32 = str::from_utf8(&payload[..]).unwrap().parse().unwrap();
            if let Some(last_packet) = last_packet {
                assert_eq!(last_packet + 1, actual);
            }
            last_packet = Some(actual);
        },
    );
    report.assert_ok();

    assert!(
        packets_received > count * 2 / 3,
        "Expected at least {} packets, got {}",
        count * 2 / 3,
        packets_received,
    );
    assert_eq!(report.summary.app_deliveries, packets_received);
}
