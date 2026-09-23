//! Regression test for deviation D15: a close path that still has control
//! output queued (most importantly the Shutdown packet queued by the
//! peer-idle timeout) must flush it to the wire before the connection
//! reports closed — otherwise the peer never learns of the close and waits
//! out its own EXP-backoff orphan timeout (~40s).

use std::time::{Duration, Instant};

use rand::{distributions::Bernoulli, prelude::StdRng, SeedableRng};
use rand_distr::Normal;

use srt_protocol::options::PacketCount;
use srt_protocol::packet::*;

pub mod simulator;

use simulator::*;

/// Finding F1 from the stateright close model (same structural root as D15):
/// under simultaneous bidirectional close with data still settling, one
/// side's receive-close used to close the connection and `check_sender_shutdown`
/// then queued that side's own Shutdown LATER in the same `check_timers`
/// pass — a committed Shutdown silently destroyed, leaving the peer to wait
/// out its drain deadline. Every side that closes must first emit its
/// Shutdown on the wire.
#[test]
fn bidirectional_close_flushes_both_shutdowns() {
    let _ = pretty_env_logger::try_init();

    let start = Instant::now();
    let mut simulation = RandomLossSimulation {
        rng: StdRng::seed_from_u64(1),
        delay_dist: Normal::new(0.0, 0.0).unwrap(),
        drop_dist: Bernoulli::new(0.0).unwrap(),
    };
    let (network, mut a, mut b) =
        simulation.build(start, Duration::from_secs(1), PacketCount(8192));
    let a_addr = network.sender.addr();
    let b_addr = network.receiver.addr();

    let mut now = start;
    // one data packet still settling (TSBPD holds it at the peer for the
    // latency window), then both application streams close at the same instant
    a.handle_data_input(now, Some((now, bytes::Bytes::from_static(b"last"))));
    a.handle_data_input(now, None);
    b.handle_data_input(now, None);

    let mut shutdowns = [0usize, 0usize];
    let mut iterations = 0u32;
    while a.is_open() || b.is_open() {
        iterations += 1;
        assert!(iterations < 1_000_000, "connections never closed");

        // mirror the real io contract: drain app output, pump the wire
        // (lossless, zero-latency ferry), then timers — only while open
        if a.is_open() {
            while a.next_data(now).is_some() {}
            while let Some((packet, _)) = a.next_packet(now) {
                if matches!(
                    &packet,
                    Packet::Control(ControlPacket {
                        control_type: ControlTypes::Shutdown,
                        ..
                    })
                ) {
                    shutdowns[0] += 1;
                }
                b.handle_packet_input(now, Ok((packet, a_addr)));
            }
        }
        if b.is_open() {
            while b.next_data(now).is_some() {}
            while let Some((packet, _)) = b.next_packet(now) {
                if matches!(
                    &packet,
                    Packet::Control(ControlPacket {
                        control_type: ControlTypes::Shutdown,
                        ..
                    })
                ) {
                    shutdowns[1] += 1;
                }
                a.handle_packet_input(now, Ok((packet, b_addr)));
            }
        }

        let next_a = if a.is_open() {
            a.check_timers(now)
        } else {
            now + Duration::from_secs(600)
        };
        let next_b = if b.is_open() {
            b.check_timers(now)
        } else {
            now + Duration::from_secs(600)
        };
        now = next_a.min(next_b).max(now + Duration::from_millis(10));
        assert!(
            now - start < Duration::from_secs(600),
            "connections never closed within 10 virtual minutes"
        );
    }

    assert_eq!(
        shutdowns,
        [1, 1],
        "each side must emit its Shutdown on the wire before closing (F1): [a, b]"
    );
}

/// A receiver whose peer goes silent closes via the peer-idle timeout, which
/// queues a Shutdown control packet. The io layer (like the DST drive loop)
/// only pumps `next_packet` while `is_open()`, so the connection must not
/// report closed while that Shutdown is still queued.
#[test]
fn idle_timeout_close_flushes_queued_shutdown() {
    let _ = pretty_env_logger::try_init();

    let start = Instant::now();
    let mut simulation = RandomLossSimulation {
        rng: StdRng::seed_from_u64(1),
        delay_dist: Normal::new(0.0, 0.0).unwrap(),
        drop_dist: Bernoulli::new(0.0).unwrap(),
    };
    let (_network, _sender, mut receiver) =
        simulation.build(start, Duration::from_secs(1), PacketCount(8192));

    let mut now = start;
    let mut shutdowns = 0;
    let mut iterations = 0u32;
    while receiver.is_open() {
        iterations += 1;
        assert!(iterations < 1_000_000, "connection never closed");

        // mirror the real consumption order: pump output, then timers
        while let Some((packet, _)) = receiver.next_packet(now) {
            if matches!(
                &packet,
                Packet::Control(ControlPacket {
                    control_type: ControlTypes::Shutdown,
                    ..
                })
            ) {
                shutdowns += 1;
            }
        }

        let next = receiver.check_timers(now);
        now = next.max(now + Duration::from_millis(10));
        assert!(
            now - start < Duration::from_secs(600),
            "connection never closed within 10 virtual minutes"
        );
    }

    assert_eq!(
        shutdowns, 1,
        "the peer-idle close must emit its Shutdown on the wire before closing (D15)"
    );
}
