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
