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
    cmp::max,
    net::SocketAddr,
    str,
    time::{Duration, Instant},
};

use rand::{prelude::StdRng, Rng, SeedableRng};
use rand_chacha::ChaCha12Rng;
use rand_distr::{Bernoulli, Normal};

use srt_protocol::{
    connection::DuplexConnection,
    options::{CryptoMode, KeySize, PacketCount},
    protocol::pending_connection::{connect::Connect, listen::Listen},
    settings::{ConnInitSettings, CookieSecret, KeyMaterialRefreshSettings, KeySettings},
};

use simulator::establish::{establish, DEFAULT_CONNECT_TIMEOUT};
use simulator::harness::{drive, FaultInjector, PacketFate};
use simulator::noise::CorrelatedLossSimulation;
use simulator::oracle::{EnvelopeParams, FaultModel, Oracle, Report};
use simulator::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Crypto {
    None,
    Ctr,
    Gcm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Net {
    Iid,
    Bursty,
    /// i.i.d. base plus 2% duplication and 2% byte corruption. Only meaningful
    /// with AES-GCM: corrupted data must fail tag verification and never reach
    /// the application (INT-1/INT-4), and wire duplicates must be deduplicated
    /// (INT-2). Plaintext corruption would legitimately deliver corrupted
    /// bytes (CTR provides no integrity), which the envelope only permits as a
    /// documented weakening — so it is not exercised here.
    DupCorrupt,
}

#[test]
fn full_lifecycle_plaintext() {
    do_full_lifecycle(4242424242, 2000, Crypto::None, Net::Iid);
    for _ in 0..10 {
        do_full_lifecycle(rand::random(), 2000, Crypto::None, Net::Iid);
    }
}

#[test]
fn full_lifecycle_ctr_rekey() {
    do_full_lifecycle(4242424242, 2000, Crypto::Ctr, Net::Iid);
    for _ in 0..10 {
        do_full_lifecycle(rand::random(), 2000, Crypto::Ctr, Net::Iid);
    }
}

#[test]
fn full_lifecycle_gcm_rekey() {
    do_full_lifecycle(4242424242, 2000, Crypto::Gcm, Net::Iid);
    for _ in 0..10 {
        do_full_lifecycle(rand::random(), 2000, Crypto::Gcm, Net::Iid);
    }
}

#[test]
fn full_lifecycle_gcm_bursty() {
    do_full_lifecycle(4242424242, 2000, Crypto::Gcm, Net::Bursty);
    for _ in 0..10 {
        do_full_lifecycle(rand::random(), 2000, Crypto::Gcm, Net::Bursty);
    }
}

#[test]
fn full_lifecycle_gcm_duplication_and_corruption() {
    // every pinned seed below is a regression: each once panicked, hung, or
    // failed the envelope. In order: a corrupted control packet read as a
    // spurious Shutdown and ended the stream early (legal; the workload
    // asserts now scale to the lived stream); a corrupted KMREQ duplicate's
    // salt poisoned the receiver's nonces and wedged it deaf (D23 — salt is
    // now a session constant, and COMP-5's mass-stagnation bound would catch
    // any such wedge); a corrupted conclusion KM rejected the handshake
    // (BadSecret — now retried); a corrupted control timestamp anchored the
    // TSBPD clock ~900ms off (LAT-1 storm); a wrap-crossing DropRequest range
    // panicked the oracle ledger's BTreeMap::range; hostile ACK RTT variance
    // overflowed RTO arithmetic; a KK-bit downgrade bypassed GCM auth and
    // livelocked the release timer; a corrupted KM key-flags byte reached
    // aes_unwrap, and a corrupted DropRequest range inverted
    // ReceiveBuffer::drop_packets' clamped indices
    do_full_lifecycle(6066733560015614002, 2000, Crypto::Gcm, Net::DupCorrupt);
    do_full_lifecycle(17553940596858320990, 2000, Crypto::Gcm, Net::DupCorrupt);
    do_full_lifecycle(17440425835683864212, 2000, Crypto::Gcm, Net::DupCorrupt);
    do_full_lifecycle(14762902539885138953, 2000, Crypto::Gcm, Net::DupCorrupt);
    do_full_lifecycle(4608419048134503994, 2000, Crypto::Gcm, Net::DupCorrupt);
    do_full_lifecycle(17428204008328163286, 2000, Crypto::Gcm, Net::DupCorrupt);
    // the receiver died mid-stream while the application went on submitting
    // into it: both read as complete streams against `app_sends` and failed
    // the throughput bar for the 1071 and 1361 sends the connection was never
    // alive to carry (the detector now asks whether the *connection* survived)
    do_full_lifecycle(392038551366293218, 2000, Crypto::Gcm, Net::DupCorrupt);
    do_full_lifecycle(17149995747761525952, 2000, Crypto::Gcm, Net::DupCorrupt);
    // one flipped byte in the handshake's socket id left the caller addressing
    // a socket that does not exist, so every packet was discarded ahead of the
    // statistics and 0 of 2000 were delivered; found four times in one campaign
    // (5926743420849888013, 9310509030443626042, 1351069714570807535), each at
    // a different byte of the field
    do_full_lifecycle(12497489098852308130, 2000, Crypto::Gcm, Net::DupCorrupt);
    do_full_lifecycle(9057710093616227324, 2000, Crypto::Gcm, Net::DupCorrupt);
    do_full_lifecycle(14326474929215152156, 2000, Crypto::Gcm, Net::DupCorrupt);
    do_full_lifecycle(4242424242, 2000, Crypto::Gcm, Net::DupCorrupt);
    // corruption of an induction response's SYN cookie makes the caller echo a
    // cookie the listener must ignore forever (answering one is an
    // amplification vector), so the attempt can only end by giving up — which
    // `establish` now does at the io layer's connect timeout, the way the
    // composed system does, instead of spinning to the harness time limit
    do_full_lifecycle(10300223203473958044, 2000, Crypto::Gcm, Net::DupCorrupt);
    // a 32-packet default send buffer (46592 bytes, the minimum legal *receive*
    // buffer) let the sender's too-late drop shed most of the stream; the
    // default now matches libsrt's 8192 packets in both directions
    do_full_lifecycle(17047719931364210313, 2000, Crypto::Gcm, Net::DupCorrupt);
    // a NAK for already-acknowledged data was answered with a DropRequest,
    // telling the receiver to abandon packets that had arrived; the stream
    // stagnated for 1434 consecutive sends
    do_full_lifecycle(854232238536033180, 2000, Crypto::Gcm, Net::DupCorrupt);
    // a one-byte flip of the HSRESP's 16-bit latency field (1000ms = 0x03E8 ->
    // 7656ms = 0x1DE8) left the two sides on different latency contracts; the
    // envelope judged delivery against the sender's inflated view and reported
    // all 1995 deliveries as early
    do_full_lifecycle(12415707323260571063, 2000, Crypto::Gcm, Net::DupCorrupt);
    // a corrupted control packet read as a spurious Shutdown killed the stream
    // 32 sends in; with a 1s latency nothing had reached its play time, so zero
    // deliveries was correct and the throughput expectation was what was wrong
    do_full_lifecycle(6429571807466601022, 2000, Crypto::Gcm, Net::DupCorrupt);
    // a corrupted (unauthenticated) init_seq_num offset the two sides' sequence
    // spaces by 161, so the receiver read the gap as loss and the sender
    // answered for sequences it never sent: 161 phantom drops
    do_full_lifecycle(8847533598689434977, 2000, Crypto::Gcm, Net::DupCorrupt);
    do_full_lifecycle(7347448989485254242, 2000, Crypto::Gcm, Net::DupCorrupt);
    // 193 packets were still inside their TSBPD window when the connection
    // closed; libsrt discards that tail too, so it is not stagnation
    do_full_lifecycle(11030119665498685140, 2000, Crypto::Gcm, Net::DupCorrupt);
    // a corrupted conclusion response echoed an initial sequence number
    // 3,801,088 away from the one sent, leaving the receiver's buffer that far
    // ahead of the sender's data: every packet arrived too late, nothing was
    // acknowledged, and an apparently-established connection delivered nothing
    do_full_lifecycle(539041290483274107, 2000, Crypto::Gcm, Net::DupCorrupt);
    do_full_lifecycle(16272284118837065399, 2000, Crypto::Gcm, Net::DupCorrupt);
}

/// Deviation D1, fixed, demonstrated end-to-end: with `too_late_packet_drop
/// = false` negotiated by a real handshake over a network whose 1.5s one-way
/// delay defeats the (now-gated) sender drop window, the stream must be
/// quasi-reliable — the sender retransmits until acknowledged, the receiver
/// waits out every gap, and all data arrives. This was the D1 stall canary;
/// it now guards the fix: the sender emits no DropRequests (COMP-4) and
/// delivery makes progress within the retransmission-rounds bound (COMP-5).
#[test]
fn full_lifecycle_tlpktdrop_off_is_reliable() {
    let report = do_tlpktdrop_off(4242424242, 1000);
    assert!(
        report.observations.iter().all(|o| o.tag != "D1"),
        "the D1 observation should no longer exist: {report:?}"
    );
    assert_eq!(report.summary.drop_request_ranges, 0);
}

#[test]
fn full_lifecycle_is_deterministic() {
    for &(crypto, net) in &[
        (Crypto::None, Net::Iid),
        (Crypto::Gcm, Net::Iid),
        (Crypto::Gcm, Net::Bursty),
        (Crypto::Gcm, Net::DupCorrupt),
    ] {
        let report_a = do_full_lifecycle(777, 500, crypto, net);
        let report_b = do_full_lifecycle(777, 500, crypto, net);
        assert_eq!(
            format!("{report_a:?}"),
            format!("{report_b:?}"),
            "nondeterministic report for {crypto:?} {net:?}"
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

fn fault_closure(seed: u64, start: Instant, net: Net) -> Box<dyn FnMut(Instant) -> PacketFate> {
    const BASE_LOSS: f64 = 0.02;
    match net {
        Net::Iid => {
            let mut iid = RandomLossSimulation {
                rng: StdRng::seed_from_u64(seed),
                delay_dist: Normal::new(0.02, 0.004).unwrap(),
                drop_dist: Bernoulli::new(BASE_LOSS).unwrap(),
            };
            Box::new(move |now| iid.next_packet_schedule(now).into())
        }
        Net::Bursty => {
            let mut correlated = CorrelatedLossSimulation::new(
                seed,
                start,
                BASE_LOSS,
                0.2,
                Duration::from_millis(50),
                Duration::from_millis(30),
                Duration::from_millis(300),
            );
            Box::new(move |now| correlated.next_packet_schedule(now).into())
        }
        Net::DupCorrupt => {
            let mut iid = RandomLossSimulation {
                rng: StdRng::seed_from_u64(seed),
                delay_dist: Normal::new(0.02, 0.004).unwrap(),
                drop_dist: Bernoulli::new(BASE_LOSS).unwrap(),
            };
            let mut injector = FaultInjector::new(
                seed,
                move |now: Instant| iid.next_packet_schedule(now),
                0.02,
                0.02,
            );
            Box::new(move |now| injector.fate(now))
        }
    }
}

/// Random-seed soak campaign. Not a gate: the gating tests above run pinned
/// seeds, which is what a CI job should assert on, while *discovery* belongs
/// here — a new failure becomes a new pinned seed rather than a red build for
/// whoever happened to push.
///
/// Parameterised by environment so one invocation per configuration can run in
/// parallel: `SOAK_SECONDS` (wall-clock budget, default 60), `SOAK_BASE` (the
/// seed stream, so a campaign replays exactly), and `SOAK_CONFIG` (one of
/// `gcm-dupcorrupt`, `gcm-bursty`, `ctr-iid`, `plain-bursty`).
///
/// Each seed runs inside `catch_unwind` so a failure records the seed and the
/// batch continues; the test fails at the end with every failing seed listed.
#[test]
#[ignore = "soak: random-seed discovery campaign, run manually or in a soak lane"]
fn full_lifecycle_soak() {
    use std::panic::{catch_unwind, AssertUnwindSafe};

    fn env_u64(name: &str, default: u64) -> u64 {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    let budget = Duration::from_secs(env_u64("SOAK_SECONDS", 60));
    let base = env_u64("SOAK_BASE", 0);
    let config = std::env::var("SOAK_CONFIG").unwrap_or_else(|_| "gcm-dupcorrupt".into());
    let (crypto, net) = match config.as_str() {
        "gcm-dupcorrupt" => (Crypto::Gcm, Net::DupCorrupt),
        "gcm-bursty" => (Crypto::Gcm, Net::Bursty),
        "ctr-iid" => (Crypto::Ctr, Net::Iid),
        // not a configuration the gating tests use (CTR has no tag, so
        // corrupted payloads reach the application and trip INT-1 legitimately)
        // — included so a soak can tell a handshake-phase failure apart from a
        // data-phase one and answer "does this need GCM at all?"
        "ctr-dupcorrupt" => (Crypto::Ctr, Net::DupCorrupt),
        "plain-bursty" => (Crypto::None, Net::Bursty),
        other => panic!("unknown SOAK_CONFIG {other}"),
    };

    // SOAK_SEED reproduces exactly one seed with the normal panic hook and
    // full report output — the way a campaign finding gets diagnosed
    if let Ok(seed) = std::env::var("SOAK_SEED") {
        let seed: u64 = seed.parse().expect("SOAK_SEED must be a u64");
        eprintln!("SOAK SINGLE config={config} seed={seed}");
        do_full_lifecycle(seed, 2000, crypto, net);
        return;
    }

    let deadline = Instant::now() + budget;
    let mut rng = StdRng::seed_from_u64(base);
    let mut failures: Vec<u64> = Vec::new();
    let mut runs = 0u64;

    // the default hook would print a backtrace per failing seed, which buries
    // the campaign summary; the payload is captured and reported instead
    let previous_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));

    while Instant::now() < deadline {
        let seed: u64 = rng.gen();
        runs += 1;
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
            do_full_lifecycle(seed, 2000, crypto, net)
        })) {
            let why = payload
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| payload.downcast_ref::<&str>().copied())
                .unwrap_or("<non-string panic>")
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            eprintln!("SOAK FAIL config={config} seed={seed} why={why}");
            failures.push(seed);
        }
    }

    std::panic::set_hook(previous_hook);

    eprintln!(
        "SOAK DONE config={config} base={base} runs={runs} failures={}: {failures:?}",
        failures.len()
    );
    assert!(
        failures.is_empty(),
        "soak found {} failing seed(s) in config {config}: {failures:?}",
        failures.len()
    );
}

fn do_full_lifecycle(seed: u64, packets: usize, crypto: Crypto, net: Net) -> Report {
    println!("full_lifecycle seed is {seed} ({crypto:?}, {net:?})");

    let _ = pretty_env_logger::try_init();

    const PACKET_SPACING: Duration = Duration::from_millis(2);
    const BASE_LOSS: f64 = 0.02;

    let caller_addr: SocketAddr = ([127, 0, 0, 1], 2222).into();
    let listener_addr: SocketAddr = ([127, 0, 0, 1], 2224).into();
    let start = Instant::now();

    let mut schedule = fault_closure(seed, start, net);

    let mut network = NetworkSimulator::new(caller_addr, listener_addr);

    // a real handshake over the same faulty network. Corruption can turn a
    // conclusion's key material into a BadSecret rejection (indistinguishable
    // from a wrong passphrase) — retry with fresh socket ids, like an
    // application would
    let mut attempt = 0u64;
    let pair = loop {
        let caller_settings = settings(seed, attempt * 4 + 1, crypto, start);
        let starting_seqnum = ChaCha12Rng::seed_from_u64(seed ^ 3 ^ attempt).gen();
        let caller = Connect::new(
            listener_addr,
            caller_addr.ip(),
            caller_settings,
            None,
            starting_seqnum,
        );
        let listener = Listen::new(settings(seed, attempt * 4 + 2, crypto, start), false);
        match establish(
            &mut network,
            &mut schedule,
            caller,
            listener,
            start,
            DEFAULT_CONNECT_TIMEOUT,
        ) {
            // A corrupted socket id in the handshake response leaves the
            // caller addressing a socket that does not exist. Every packet is
            // then discarded by `DuplexConnection::handle_packet`'s socket-id
            // filter -- which sits ahead of the statistics, so they do not even
            // count it -- and the session is blackholed end to end: four soak
            // seeds delivered 0 of 2000 this way, each from one flipped byte at
            // a different position in the field.
            //
            // It is the fourth unauthenticated handshake field found to
            // silently desynchronize a session, after latency, the initial
            // sequence number, and the key length, and the only one of the four
            // with nothing local to validate against: the socket id is learned
            // from the peer, so the caller cannot check it. Production
            // discovers it by the peer-idle timeout instead, because that same
            // filter also sits ahead of `timers.reset_exp`, and then
            // reconnects. That takes ~5s -- longer than this workload's stream
            // -- so reconnect here the way the io layer would, rather than
            // measuring delivery across a session that was dead on arrival.
            Ok(pair)
                if pair.caller.settings.remote_sockid != pair.listener.settings.local_sockid
                    || pair.listener.settings.remote_sockid
                        != pair.caller.settings.local_sockid =>
            {
                assert_eq!(
                    net,
                    Net::DupCorrupt,
                    "only wire corruption can disagree on socket ids \
                     (caller addresses {:?}, listener is {:?})",
                    pair.caller.settings.remote_sockid,
                    pair.listener.settings.local_sockid,
                );
                println!(
                    "handshake attempt {attempt} agreed on no socket id \
                     (caller addresses {:?}, listener is {:?}); retrying",
                    pair.caller.settings.remote_sockid, pair.listener.settings.local_sockid,
                );
                attempt += 1;
                assert!(
                    attempt < 10,
                    "handshake blackholed {attempt} times in a row"
                );
                continue;
            }
            Ok(pair) => break pair,
            Err(rejection) => {
                println!("handshake attempt {attempt} rejected: {rejection:?}; retrying");
                attempt += 1;
                assert!(attempt < 10, "handshake rejected {attempt} times in a row");
            }
        }
    };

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
        receiver.settings(),
        start,
        FaultModel {
            loss_rate: BASE_LOSS,
            reorder: true,
            correlated: net == Net::Bursty,
            duplication: net == Net::DupCorrupt,
            corruption: net == Net::DupCorrupt,
            corruption_rate: if net == Net::DupCorrupt { 0.02 } else { 0.0 },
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
    if std::env::var("SOAK_DUMP").is_ok() {
        eprintln!("SOFT: {:#?}", report.soft);
    }
    report.assert_ok();

    // Control packets are unauthenticated, so under the corruption fault model
    // a flipped byte can turn one into a spurious Shutdown and legally end the
    // connection mid-stream (libsrt behaves identically; on a real network the
    // UDP checksum absorbs most of these). The envelope still holds — the
    // oracle checked it above — but the throughput expectations only make
    // sense for the part of the stream the connection lived to carry.
    //
    // Death comes in two shapes, and only one of them is visible to the
    // application. When the connection breaks *under* it, its submission loop
    // stops, so `app_sends` falls short of the workload — and everything still
    // inside the TSBPD pipeline at that moment is stranded, so a stream killed
    // 32 sends in, at a 1s latency and 2ms spacing, correctly delivers nothing
    // at all (seed 6066733560015614002: the sender died at +62ms and the
    // receiver lived on to +7.4s with nothing left to receive).
    //
    // When the *receiver* dies the application cannot tell: it goes on
    // submitting into a socket that will never deliver again, and `app_sends`
    // reaches the full workload. Soak seeds 392038551366293218 and
    // 17149995747761525952 died with their receiver gone 1.1s and 1.7s before
    // the last send — the sender did not learn of it for another 2.4s — so
    // both read as complete streams by that measure and then failed the
    // throughput bar for the 1071 and 1361 sends the connection was never
    // alive to carry. The receiver's close time is the signal, and the oracle
    // already derives the deliverable count from it for COMP-5 (a closing
    // connection returns no data whose time has not come: libsrt
    // `receiveMessage`, core.cpp:7492-7500).
    let effective = report.summary.app_sends;
    let deliverable = if effective < packets {
        let pipeline =
            receiver.settings().recv_tsbpd_latency.as_micros() / PACKET_SPACING.as_micros().max(1);
        effective.saturating_sub(pipeline as usize)
    } else {
        report.summary.deliverable_sends
    };
    let terminated_early = deliverable < packets;
    if terminated_early {
        assert_eq!(
            net,
            Net::DupCorrupt,
            "only wire corruption may terminate the stream early \
             ({deliverable} of {packets} sends were deliverable)"
        );
        println!(
            "note: the connection died with {} of {packets} sends still to carry \
             (a corrupted control packet can read as Shutdown)",
            packets - deliverable
        );
    }

    // Workload expectations, against the part of the stream the connection
    // lived to carry. A normal close drains the TSBPD pipeline (it waits
    // 2x latency), so `deliverable` equals `effective` there and the bar is
    // unchanged; only an abrupt death narrows it.
    assert!(
        total_recvd >= deliverable * 2 / 3,
        "received {total_recvd} packets, expected >= {} (of {effective} submitted, \
         {deliverable} deliverable)",
        deliverable * 2 / 3
    );
    assert_eq!(report.summary.app_deliveries, total_recvd);
    if crypto != Crypto::None && !terminated_early {
        // the rekey machinery must actually be exercised. The floor scales
        // with the stream: a commission needs ~64 sent packets (kmrefreshrate)
        // AND, since D21 pacing, an ACK front past the retiring generation —
        // under faults the front lags recovery, which the efficient
        // retransmission algorithm (default since this option landed) resolves
        // one re-report cycle slower than aggressive's redundant double-sends.
        // A 2000-packet run still refreshes dozens of times; a 500-packet,
        // ~1s run under dup+corrupt may legitimately complete only one
        // commission before the stream ends.
        let floor = max(1, packets / 500);
        assert!(
            report.summary.km_refresh_requests >= floor as u64,
            "expected at least {floor} key refreshes over {packets} packets, saw {}",
            report.summary.km_refresh_requests
        );
    }

    report
}

/// Deviation D21, fixed, demonstrated end-to-end: an encrypted stream over a
/// deep (3s-RTT) link with an aggressive 64/16 key refresh. Every retransmission
/// is hundreds of packets — several key generations — behind the live edge, so
/// before the fix a retransmitted packet was encrypted under a key both ends had
/// already retired: under CTR it decrypted to garbage (INT-1); under GCM its tag
/// failed and the `too_late_packet_drop = false` connection wedged on the
/// endless re-NAK of undecryptable ciphertext. Sender-side key-retirement pacing
/// now holds each key commission until the send buffer has drained every packet
/// under the key it would retire, so the stream delivers completely with no
/// decryption errors (INT-5).
#[test]
fn full_lifecycle_ctr_deep_tail_rekey() {
    // once garbage-on-delivery (INT-1) before key-retirement pacing
    do_deep_tail_rekey(0x0DD_C0FFEE, 2000, Crypto::Ctr);
    for _ in 0..4 {
        do_deep_tail_rekey(rand::random(), 2000, Crypto::Ctr);
    }
}

#[test]
fn full_lifecycle_gcm_deep_tail_rekey() {
    // once a permanent wedge (re-NAK storm on undecryptable ciphertext) before
    // the fix; the runaway guard in drive() would fire. Now: full delivery.
    do_deep_tail_rekey(0x0DD_C0FFEE, 2000, Crypto::Gcm);
    for _ in 0..4 {
        do_deep_tail_rekey(rand::random(), 2000, Crypto::Gcm);
    }
}

/// Shared body for the deep-tail rekey tests: `too_late_packet_drop = false`
/// (so late retransmissions are delivered rather than dropped, exposing a
/// retired-key retransmission instead of masking it as loss) with encryption
/// and the aggressive 64/16 refresh from [`settings`].
fn do_deep_tail_rekey(seed: u64, packets: usize, crypto: Crypto) -> Report {
    println!("deep_tail_rekey seed is {seed} ({crypto:?})");

    let _ = pretty_env_logger::try_init();

    let caller_addr: SocketAddr = ([127, 0, 0, 1], 2222).into();
    let listener_addr: SocketAddr = ([127, 0, 0, 1], 2224).into();
    let start = Instant::now();

    // 1.5s one-way delay (3s RTT): every retransmission is several 64-packet
    // key generations behind the live edge
    let mut sim = RandomLossSimulation {
        rng: StdRng::seed_from_u64(seed),
        delay_dist: Normal::new(1.5, 0.2).unwrap(),
        drop_dist: Bernoulli::new(0.04).unwrap(),
    };
    let mut schedule = move |now: Instant| PacketFate::from(sim.next_packet_schedule(now));

    let mut caller_settings = settings(seed, 1, crypto, start);
    caller_settings.too_late_packet_drop = false;
    caller_settings.send_buffer_size = PacketCount(8192);
    caller_settings.recv_buffer_size = PacketCount(8192);
    let mut listener_settings = settings(seed, 2, crypto, start);
    listener_settings.too_late_packet_drop = false;
    listener_settings.send_buffer_size = PacketCount(8192);
    listener_settings.recv_buffer_size = PacketCount(8192);

    let starting_seqnum = ChaCha12Rng::seed_from_u64(seed ^ 3).gen();
    let caller = Connect::new(
        listener_addr,
        caller_addr.ip(),
        caller_settings,
        None,
        starting_seqnum,
    );
    let listener = Listen::new(listener_settings, false);

    let mut network = NetworkSimulator::new(caller_addr, listener_addr);
    // 1.5s one-way delay: a handshake needs two round trips, so the default
    // 5s deadline would abandon every attempt before it could complete — a real
    // deployment on such a link raises connect.timeout the same way
    let pair = establish(
        &mut network,
        &mut schedule,
        caller,
        listener,
        start,
        Duration::from_secs(30),
    )
    .expect("deep-tail rekey handshake should not be rejected");

    let mut sender = DuplexConnection::new(pair.caller);
    let mut receiver = DuplexConnection::new(pair.listener);

    let rtt = sender.settings().rtt;
    let mut params = EnvelopeParams::new(
        sender.settings(),
        receiver.settings(),
        start,
        FaultModel {
            loss_rate: 0.04,
            reorder: true,
            ..Default::default()
        },
    );
    params.early_tolerance += rtt;
    params.latency_tolerance += rtt;
    params.mean_rtt_hint = rtt;
    let oracle = Oracle::new(params);

    input_data_simulation(
        pair.connected_at,
        packets,
        Duration::from_millis(10),
        &mut network.sender,
    );

    let mut total_recvd = 0usize;
    let report = drive(
        &mut network,
        &mut sender,
        &mut receiver,
        oracle,
        &mut schedule,
        start,
        |_, _, _| total_recvd += 1,
    );
    // key-retirement pacing keeps every retired key alive until its data is
    // acknowledged, so no retransmission is ever undecryptable: INT-1 (no
    // garbage) and INT-5 (no decrypt errors) both hold, and the quasi-reliable
    // (tlpktdrop=off) stream delivers in full
    report.assert_ok();
    assert_eq!(
        total_recvd,
        packets,
        "deep-tail rekey must deliver everything; lost {} packet(s)",
        packets - total_recvd
    );

    report
}

/// A full-lifecycle run with `too_late_packet_drop = false` on both sides,
/// negotiated through the real handshake. See
/// [`full_lifecycle_tlpktdrop_off_stalls_d1`].
fn do_tlpktdrop_off(seed: u64, packets: usize) -> Report {
    println!("tlpktdrop_off seed is {seed}");

    let _ = pretty_env_logger::try_init();

    let caller_addr: SocketAddr = ([127, 0, 0, 1], 2222).into();
    let listener_addr: SocketAddr = ([127, 0, 0, 1], 2224).into();
    let start = Instant::now();

    // the stall needs the sender's too-late drop (window max(1.25*latency, 1s))
    // to fire before retransmission can succeed: a 1.5s one-way delay (3s RTT)
    // guarantees every retransmission arrives after the drop window
    let mut sim = RandomLossSimulation {
        rng: StdRng::seed_from_u64(seed),
        delay_dist: Normal::new(1.5, 0.2).unwrap(),
        drop_dist: Bernoulli::new(0.04).unwrap(),
    };
    let mut schedule = move |now: Instant| PacketFate::from(sim.next_packet_schedule(now));

    let mut caller_settings = settings(seed, 1, Crypto::None, start);
    caller_settings.too_late_packet_drop = false;
    // the default send buffer (~32 packets) is far smaller than one 3s-RTT
    // flight at 100 pkt/s: live-mode capacity eviction would silently
    // discard unacked data, which no amount of retransmission can recover
    caller_settings.send_buffer_size = PacketCount(8192);
    caller_settings.recv_buffer_size = PacketCount(8192);
    let mut listener_settings = settings(seed, 2, Crypto::None, start);
    listener_settings.too_late_packet_drop = false;
    listener_settings.send_buffer_size = PacketCount(8192);
    listener_settings.recv_buffer_size = PacketCount(8192);

    let starting_seqnum = ChaCha12Rng::seed_from_u64(seed ^ 3).gen();
    let caller = Connect::new(
        listener_addr,
        caller_addr.ip(),
        caller_settings,
        None,
        starting_seqnum,
    );
    let listener = Listen::new(listener_settings, false);

    let mut network = NetworkSimulator::new(caller_addr, listener_addr);
    // 1.5s one-way delay: a handshake needs two round trips, so the default
    // 5s deadline would abandon every attempt before it could complete — a real
    // deployment on such a link raises connect.timeout the same way
    let pair = establish(
        &mut network,
        &mut schedule,
        caller,
        listener,
        start,
        Duration::from_secs(30),
    )
    .expect("plaintext i.i.d.-loss handshake should not be rejected");
    assert!(
        !pair.caller.settings.too_late_packet_drop,
        "both sides disabled TLPKTDROP, so it must negotiate off"
    );

    let mut sender = DuplexConnection::new(pair.caller);
    let mut receiver = DuplexConnection::new(pair.listener);

    let rtt = sender.settings().rtt;
    let mut params = EnvelopeParams::new(
        sender.settings(),
        receiver.settings(),
        start,
        FaultModel {
            loss_rate: 0.04,
            reorder: true,
            ..Default::default()
        },
    );
    params.early_tolerance += rtt;
    params.latency_tolerance += rtt;
    // COMP-5's tlpktdrop=off watchdog budgets retransmission rounds in RTTs
    params.mean_rtt_hint = rtt;
    let oracle = Oracle::new(params);

    input_data_simulation(
        pair.connected_at,
        packets,
        Duration::from_millis(10),
        &mut network.sender,
    );

    let mut total_recvd = 0usize;
    let report = drive(
        &mut network,
        &mut sender,
        &mut receiver,
        oracle,
        &mut schedule,
        start,
        |_, _, _| total_recvd += 1,
    );
    report.assert_ok();

    // quasi-reliable: every loss is recovered by retransmission, so the
    // whole stream arrives despite the 3s RTT dwarfing the old drop window
    assert_eq!(
        total_recvd,
        packets,
        "tlpktdrop=off must deliver everything; lost {} packet(s)",
        packets - total_recvd
    );

    report
}
