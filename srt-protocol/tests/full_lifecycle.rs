//! Full-lifecycle deterministic simulation: a *real* handshake (induction
//! cookies, HSv5 conclusion, capability negotiation, key-material exchange)
//! over the faulty network, followed by an encrypted data phase with forced
//! key refreshes, drain, and shutdown — all under the envelope oracle.
//!
//! This exercises what `RandomLossSimulation::build` fabricates away: genuine
//! RTT, a responder clock base of `now - rtt/2`, negotiated latency/flags, and
//! KM refresh (KMREQ/KMRSP) racing loss and bursts. The envelope's latency
//! tolerances are widened by the measured RTT to absorb the clock-base term
//! (see the latency module docs: ±RTT/2 is a documented error term that the
//! pre-connected harness zeroes out).

pub mod simulator;

use std::{
    net::SocketAddr,
    str,
    time::{Duration, Instant},
};

use rand::{prelude::StdRng, Rng, SeedableRng};
use rand_chacha::ChaCha12Rng;
use rand_distr::{Bernoulli, Normal};

use srt_protocol::{
    connection::DuplexConnection,
    options::{CryptoMode, KeySize},
    protocol::pending_connection::{connect::Connect, listen::Listen},
    settings::{ConnInitSettings, CookieSecret, KeyMaterialRefreshSettings, KeySettings},
};

use simulator::establish::establish;
use simulator::harness::drive;
use simulator::noise::CorrelatedLossSimulation;
use simulator::oracle::{EnvelopeParams, FaultModel, Oracle, Report};
use simulator::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Crypto {
    None,
    Ctr,
    Gcm,
}

#[test]
fn full_lifecycle_plaintext() {
    do_full_lifecycle(4242424242, 2000, Crypto::None, false);
    for _ in 0..10 {
        do_full_lifecycle(rand::random(), 2000, Crypto::None, false);
    }
}

#[test]
fn full_lifecycle_ctr_rekey() {
    do_full_lifecycle(4242424242, 2000, Crypto::Ctr, false);
    for _ in 0..10 {
        do_full_lifecycle(rand::random(), 2000, Crypto::Ctr, false);
    }
}

#[test]
fn full_lifecycle_gcm_rekey() {
    do_full_lifecycle(4242424242, 2000, Crypto::Gcm, false);
    for _ in 0..10 {
        do_full_lifecycle(rand::random(), 2000, Crypto::Gcm, false);
    }
}

#[test]
fn full_lifecycle_gcm_bursty() {
    do_full_lifecycle(4242424242, 2000, Crypto::Gcm, true);
    for _ in 0..10 {
        do_full_lifecycle(rand::random(), 2000, Crypto::Gcm, true);
    }
}

#[test]
fn full_lifecycle_is_deterministic() {
    for &(crypto, bursty) in &[
        (Crypto::None, false),
        (Crypto::Gcm, false),
        (Crypto::Gcm, true),
    ] {
        let report_a = do_full_lifecycle(777, 500, crypto, bursty);
        let report_b = do_full_lifecycle(777, 500, crypto, bursty);
        assert_eq!(
            format!("{report_a:?}"),
            format!("{report_b:?}"),
            "nondeterministic report for {crypto:?} bursty={bursty}"
        );
    }
}

fn settings(seed: u64, channel: u64, crypto: Crypto, start: Instant) -> ConnInitSettings {
    let mut rng = ChaCha12Rng::seed_from_u64(seed ^ channel);
    let key_settings = match crypto {
        Crypto::None => None,
        Crypto::Ctr | Crypto::Gcm => Some(KeySettings {
            key_size: KeySize::AES128,
            passphrase: "a strong passphrase".into(),
        }),
    };
    let crypto_mode = match crypto {
        Crypto::Gcm => CryptoMode::Gcm,
        _ => CryptoMode::Auto,
    };
    let mut secret = [0u8; 16];
    // both sides may share a cookie secret in simulation; only listeners use it
    secret[..8].copy_from_slice(&seed.to_le_bytes());
    secret[8..].copy_from_slice(&channel.to_le_bytes());

    ConnInitSettings {
        local_sockid: rng.gen(),
        key_settings,
        crypto_mode,
        // tiny refresh window: a rekey roughly every 64 data packets, so a
        // 2000-packet stream exercises ~30 refreshes racing loss
        key_refresh: KeyMaterialRefreshSettings::new(64, 16).unwrap(),
        send_latency: Duration::from_secs(1),
        recv_latency: Duration::from_secs(1),
        cookie_secret: CookieSecret::from(secret),
        clock_anchor: (start, 0),
        rng,
        ..Default::default()
    }
}

fn do_full_lifecycle(seed: u64, packets: usize, crypto: Crypto, bursty: bool) -> Report {
    println!("full_lifecycle seed is {seed} ({crypto:?}, bursty={bursty})");

    let _ = pretty_env_logger::try_init();

    const PACKET_SPACING: Duration = Duration::from_millis(2);
    const BASE_LOSS: f64 = 0.02;

    let caller_addr: SocketAddr = ([127, 0, 0, 1], 2222).into();
    let listener_addr: SocketAddr = ([127, 0, 0, 1], 2224).into();
    let start = Instant::now();

    // fault model: i.i.d. or correlated bursts, both seeded
    let mut iid = RandomLossSimulation {
        rng: StdRng::seed_from_u64(seed),
        delay_dist: Normal::new(0.02, 0.004).unwrap(),
        drop_dist: Bernoulli::new(BASE_LOSS).unwrap(),
    };
    let mut correlated = CorrelatedLossSimulation::new(
        seed,
        start,
        BASE_LOSS,
        0.2,
        Duration::from_millis(50),
        Duration::from_millis(30),
        Duration::from_millis(300),
    );
    let mut schedule = move |now: Instant| {
        if bursty {
            correlated.next_packet_schedule(now)
        } else {
            iid.next_packet_schedule(now)
        }
    };

    let mut network = NetworkSimulator::new(caller_addr, listener_addr);

    // a real handshake over the same faulty network
    let caller_settings = settings(seed, 1, crypto, start);
    let starting_seqnum = ChaCha12Rng::seed_from_u64(seed ^ 3).gen();
    let caller = Connect::new(
        listener_addr,
        caller_addr.ip(),
        caller_settings,
        None,
        starting_seqnum,
    );
    let listener = Listen::new(settings(seed, 2, crypto, start), false);

    let pair = establish(&mut network, &mut schedule, caller, listener, start);

    assert_eq!(
        pair.caller.settings.cipher.is_some(),
        crypto != Crypto::None,
        "key material negotiation outcome mismatch"
    );

    let mut sender = DuplexConnection::new(pair.caller);
    let mut receiver = DuplexConnection::new(pair.listener);

    // widen the latency tolerances by the measured RTT: with a real handshake
    // the responder's clock base is only accurate to ~RTT/2 (draft §4.5)
    let rtt = sender.settings().rtt;
    let mut params = EnvelopeParams::new(
        sender.settings(),
        start,
        FaultModel {
            loss_rate: BASE_LOSS,
            reorder: true,
            correlated: bursty,
            ..Default::default()
        },
    );
    params.early_tolerance += rtt;
    params.latency_tolerance += rtt;
    let oracle = Oracle::new(params);

    input_data_simulation(
        pair.connected_at,
        packets,
        PACKET_SPACING,
        &mut network.sender,
    );

    let mut total_recvd = 0usize;
    let mut last_data = 0i32;
    let report = drive(
        &mut network,
        &mut sender,
        &mut receiver,
        oracle,
        &mut schedule,
        start,
        |_, _, payload| {
            let id: i32 = str::from_utf8(payload).unwrap().parse().unwrap();
            assert!(id > last_data, "received {id} after {last_data}");
            last_data = id;
            total_recvd += 1;
        },
    );
    report.assert_ok();

    // workload expectations
    assert!(
        total_recvd > packets * 2 / 3,
        "received {total_recvd} packets, expected > {}",
        packets * 2 / 3
    );
    assert_eq!(report.summary.app_sends, packets);
    assert_eq!(report.summary.app_deliveries, total_recvd);
    if crypto != Crypto::None {
        assert!(
            report.summary.km_refresh_requests > 5,
            "expected many key refreshes, saw {}",
            report.summary.km_refresh_requests
        );
    }

    report
}
