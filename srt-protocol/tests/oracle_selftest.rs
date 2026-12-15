//! Negative tests for the envelope oracle: hand-built event streams must trigger
//! the clauses they violate. This is the proof the oracle is not vacuous — every
//! checkable clause has a test here that makes it fire.

pub mod simulator;

use std::time::{Duration, Instant};

use bytes::Bytes;
use srt_protocol::{packet::*, statistics::SocketStatistics};

use simulator::oracle::{Clause, EnvelopeParams, FaultModel, Oracle, Report, Side, WireFate};

const LATENCY: Duration = Duration::from_millis(100);

/// A corrupted handshake-extension latency field leaves the two sides on
/// different contracts: the sender negotiates one latency, the receiver
/// applies another, and nothing can detect it (the extension is
/// unauthenticated — D23's class). LAT-1 must be judged against the latency
/// the RECEIVER applies, since that is what gates release
/// (`now >= instant_from(ts) + recv_tsbpd_latency`). Judging it against the
/// sender's inflated view reported every delivery in the stream as early.
#[test]
fn asymmetric_latency_judges_lat_1_by_the_receivers_contract() {
    let start = Instant::now();
    let mut p = params(start, FaultModel::default());
    // the sender believes 7.656s (a one-byte flip of a 1000ms field);
    // the receiver still applies 1s and releases accordingly
    p.send_latency = Duration::from_millis(7656);
    p.recv_latency = LATENCY;
    let mut oracle = Oracle::new(p);

    let payload = Bytes::from_static(b"0");
    oracle.on_app_send(start, &payload);
    let packet = data_packet(100, b"0");
    oracle.on_wire_packet(
        Side::Sender,
        start,
        &packet,
        WireFate::Delivered {
            at: start + Duration::from_millis(1),
        },
    );
    oracle.on_packet_ingested(Side::Receiver, &packet);
    oracle.on_app_deliver(start + LATENCY, start, &payload);
    oracle.on_app_send_closed(start + LATENCY);
    oracle.on_closed(Side::Sender, start + LATENCY + Duration::from_millis(10));
    oracle.on_closed(Side::Receiver, start + LATENCY + Duration::from_millis(20));

    let report = oracle.finish(start + LATENCY + Duration::from_secs(1), &stats(), &stats());
    assert!(
        !hard_clauses(&report).contains(&Clause::Lat1),
        "a delivery meeting the receiver's own latency must not read as early: {report:?}"
    );
}

/// A DropRequest covering sequences the sender never emitted must not count
/// against the conservation identity. This happens for real: the handshake's
/// `init_seq_num` is unauthenticated, so a corrupted one offsets the two
/// sides' sequence spaces, the receiver reads the gap as loss and NAKs it, and
/// the sender answers for sequences that never existed. Both sides are correct
/// on what they know; only the oracle can tell.
#[test]
fn phantom_drop_requests_do_not_break_conservation() {
    let start = Instant::now();
    let mut oracle = Oracle::new(params(start, lossy()));
    let mut now = start;
    for i in 0..10u32 {
        now = start + Duration::from_millis(u64::from(i) * 10);
        let payload = i.to_string().into_bytes();
        oracle.on_app_send(now, &Bytes::copy_from_slice(&payload));
        let packet = data_packet(100 + i, &payload);
        oracle.on_wire_packet(
            Side::Sender,
            now,
            &packet,
            WireFate::Delivered {
                at: now + Duration::from_millis(1),
            },
        );
        oracle.on_packet_ingested(Side::Receiver, &packet);
        oracle.on_app_deliver(now + LATENCY, now, &Bytes::copy_from_slice(&payload));
    }

    // the sender answers a phantom gap below the data: sequences 50..=59 were
    // never emitted, and the receiver counts all ten as dropped
    let drop = Packet::Control(ControlPacket {
        timestamp: TimeStamp::MIN,
        dest_sockid: SocketId(1),
        control_type: ControlTypes::DropRequest {
            msg_to_drop: MsgNumber(0),
            range: SeqNumber(50)..=SeqNumber(59),
        },
    });
    oracle.on_wire_packet(Side::Sender, now, &drop, WireFate::Delivered { at: now });

    oracle.on_app_send_closed(now);
    oracle.on_closed(Side::Sender, now + Duration::from_millis(10));
    oracle.on_closed(Side::Receiver, now + Duration::from_millis(20));

    let mut receiver_stats = stats();
    receiver_stats.rx_unique_data = 10;
    receiver_stats.rx_dropped_data = 10; // all phantom
    let mut sender_stats = stats();
    sender_stats.tx_unique_data = 10;

    let report = oracle.finish(now + Duration::from_secs(1), &sender_stats, &receiver_stats);
    assert!(
        !hard_clauses(&report).contains(&Clause::Con5),
        "phantom drops must not read as double-counting: {report:?}"
    );
}

/// A tail still inside its TSBPD window when the connection closes is not
/// stagnation: libsrt discards it too. `receiveMessage` on a broken or closing
/// connection reads "just for formality" — it gates on
/// `isRcvDataReady(steady_clock::now())`, which respects play time, so data
/// whose time has not come is never returned and the application gets
/// connection-lost instead (core.cpp:7492-7500).
#[test]
fn tail_inside_the_tsbpd_window_at_close_is_not_stagnation() {
    let start = Instant::now();
    let mut oracle = Oracle::new(params(start, lossy()));
    let mut now = start;
    // 200 sends 2ms apart; everything older than one latency is delivered, and
    // the final window's worth is still pending when the connection closes
    for i in 0..200u32 {
        now = start + Duration::from_millis(u64::from(i) * 2);
        let payload = i.to_string().into_bytes();
        oracle.on_app_send(now, &Bytes::copy_from_slice(&payload));
        let packet = data_packet(100 + i, &payload);
        oracle.on_wire_packet(
            Side::Sender,
            now,
            &packet,
            WireFate::Delivered {
                at: now + Duration::from_millis(1),
            },
        );
        oracle.on_packet_ingested(Side::Receiver, &packet);
        if now + LATENCY <= start + Duration::from_millis(300) {
            oracle.on_app_deliver(now + LATENCY, now, &Bytes::copy_from_slice(&payload));
        }
    }
    oracle.on_app_send_closed(now);
    oracle.on_closed(Side::Sender, start + Duration::from_millis(300));
    oracle.on_closed(Side::Receiver, start + Duration::from_millis(300));

    let report = oracle.finish(start + Duration::from_millis(400), &stats(), &stats());
    assert!(
        !hard_clauses(&report).contains(&Clause::Comp5),
        "an undelivered tail inside the TSBPD window at close is sanctioned: {report:?}"
    );
}

fn params(start: Instant, fault: FaultModel) -> EnvelopeParams {
    EnvelopeParams {
        start,
        send_latency: LATENCY,
        recv_latency: LATENCY,
        too_late_packet_drop: true,
        nak_report: true,
        encrypted: false,
        fault,
        latency_tolerance: Duration::from_millis(300),
        early_tolerance: Duration::from_millis(6),
        max_undelivered_run: 64,
        quiescence_slack: Duration::from_secs(1),
        orphan_close_bound: Duration::from_secs(120),
        mean_rtt_hint: Duration::ZERO,
    }
}

fn lossy() -> FaultModel {
    FaultModel {
        loss_rate: 0.01,
        reorder: true,
        ..Default::default()
    }
}

fn data_packet(seq: u32, payload: &[u8]) -> Packet {
    Packet::Data(DataPacket {
        seq_number: SeqNumber(seq),
        message_loc: PacketLocation::ONLY,
        in_order_delivery: false,
        encryption: DataEncryption::None,
        retransmitted: false,
        message_number: MsgNumber(seq),
        timestamp: TimeStamp::MIN,
        dest_sockid: SocketId(1),
        payload: Bytes::copy_from_slice(payload),
    })
}

fn shutdown_packet() -> Packet {
    Packet::Control(ControlPacket {
        timestamp: TimeStamp::MIN,
        dest_sockid: SocketId(1),
        control_type: ControlTypes::Shutdown,
    })
}

fn stats() -> SocketStatistics {
    SocketStatistics::default()
}

/// A DropRequest whose modular range crosses the 2^31 sequence wrap point is
/// inverted in raw u32 terms; the ledger must iterate it without panicking
/// (`BTreeMap::range` panics on start > end).
#[test]
fn wrapped_drop_request_range_is_handled() {
    let start = Instant::now();
    let mut oracle = Oracle::new(params(start, lossy()));
    let mut now = start;

    let first_seq = (1u32 << 31) - 2; // two before the wrap: covers both halves
    for i in 0..4u32 {
        let payload = i.to_string().into_bytes();
        now = start + Duration::from_millis(u64::from(i) * 10);
        oracle.on_app_send(now, &Bytes::copy_from_slice(&payload));
        let seq = (first_seq + i) & ((1 << 31) - 1);
        oracle.on_wire_packet(
            Side::Sender,
            now,
            &data_packet(seq, &payload),
            WireFate::Dropped,
        );
    }

    now += Duration::from_millis(5);
    let drop_request = Packet::Control(ControlPacket {
        timestamp: TimeStamp::MIN,
        dest_sockid: SocketId(1),
        control_type: ControlTypes::new_drop_request(
            MsgNumber(0),
            SeqNumber(first_seq)..SeqNumber(first_seq) + 4,
        ),
    });
    oracle.on_wire_packet(
        Side::Sender,
        now,
        &drop_request,
        WireFate::Delivered {
            at: now + Duration::from_millis(1),
        },
    );

    oracle.on_app_send_closed(now);
    oracle.on_closed(Side::Sender, now + Duration::from_millis(20));
    oracle.on_closed(Side::Receiver, now + Duration::from_millis(30));

    // the regression is a panic inside finish; the wrapped range must also
    // actually account for all four sends (no Comp1 hard violation)
    let report = oracle.finish(now + Duration::from_millis(40), &stats(), &stats());
    assert_eq!(report.summary.drop_request_ranges, 1);
    assert!(
        !hard_clauses(&report).contains(&Clause::Comp1),
        "wrapped DropRequest did not cover its sends: {report:?}"
    );
}

/// A compliant little run: send N payloads, emit them, deliver them on time,
/// shut down, close both sides. Returns (oracle, time cursor) before finish.
fn compliant_run(start: Instant, count: u32, fault: FaultModel) -> (Oracle, Instant) {
    let mut oracle = Oracle::new(params(start, fault));
    let mut now = start;

    for i in 0..count {
        let payload = i.to_string().into_bytes();
        now = start + Duration::from_millis(u64::from(i) * 10);
        oracle.on_app_send(now, &Bytes::copy_from_slice(&payload));
        let packet = data_packet(100 + i, &payload);
        oracle.on_wire_packet(
            Side::Sender,
            now,
            &packet,
            WireFate::Delivered {
                at: now + Duration::from_millis(1),
            },
        );
        oracle.on_packet_ingested(Side::Receiver, &packet);
        oracle.on_app_deliver(now + LATENCY, now, &Bytes::copy_from_slice(&payload));
    }

    now += Duration::from_millis(10);
    oracle.on_app_send_closed(now);
    let shutdown = shutdown_packet();
    oracle.on_wire_packet(
        Side::Sender,
        now,
        &shutdown,
        WireFate::Delivered {
            at: now + Duration::from_millis(1),
        },
    );
    oracle.on_packet_ingested(Side::Receiver, &shutdown);
    oracle.on_closed(Side::Sender, now + Duration::from_millis(20));
    oracle.on_closed(Side::Receiver, now + Duration::from_millis(30));
    (oracle, now)
}

/// Statistics consistent with what `compliant_run` fed the oracle.
fn matching_stats(count: u32) -> (SocketStatistics, SocketStatistics) {
    let mut sender = stats();
    sender.tx_all_packets = u64::from(count) + 1; // data + shutdown
    sender.tx_data = u64::from(count);
    sender.tx_unique_data = u64::from(count);
    sender.rx_all_packets = 0;

    let mut receiver = stats();
    receiver.rx_all_packets = u64::from(count) + 1;
    receiver.rx_data = u64::from(count);
    // every original was admitted exactly once and delivered: the CON-5
    // cross-side law balances (rx_unique + rx_dropped == tx_unique)
    receiver.rx_unique_data = u64::from(count);
    (sender, receiver)
}

fn hard_clauses(report: &Report) -> Vec<Clause> {
    report.hard.iter().map(|v| v.clause).collect()
}

#[test]
fn compliant_run_is_clean() {
    let start = Instant::now();
    let (oracle, now) = compliant_run(start, 5, lossy());
    let (sender, receiver) = matching_stats(5);
    let report = oracle.finish(now, &sender, &receiver);
    assert!(report.hard.is_empty(), "unexpected: {:?}", report.hard);
    assert!(report.soft.is_empty(), "unexpected: {:?}", report.soft);
}

#[test]
fn unknown_payload_fires_int_1() {
    let start = Instant::now();
    let mut oracle = Oracle::new(params(start, lossy()));
    oracle.on_app_deliver(start + LATENCY, start, &Bytes::from_static(b"never sent"));
    let report = oracle.finish(start + LATENCY, &stats(), &stats());
    assert!(hard_clauses(&report).contains(&Clause::Int1));
}

#[test]
fn self_inflicted_decrypt_failure_fires_int_5() {
    // a corruption-free run that nonetheless reports a decryption failure can
    // only mean the sender retired a key while data under it was in flight
    // (deviation D21) — a HARD INT-5 violation
    let start = Instant::now();
    let oracle = Oracle::new(params(start, lossy())); // lossy() has corruption=false
    let mut receiver = stats();
    receiver.rx_decrypt_errors = 1;
    let report = oracle.finish(start, &stats(), &receiver);
    assert!(hard_clauses(&report).contains(&Clause::Int5));
}

#[test]
fn mass_delivery_stagnation_fires_comp_5() {
    // deliveries that simply stop — every later send never delivered — must
    // fire the mass-stagnation bound even though the pairwise watchdog sees
    // no delivery pair and the run closes promptly (the key-divergence wedge)
    let start = Instant::now();
    let mut oracle = Oracle::new(params(start, lossy()));
    let mut now = start;
    for i in 0..100u32 {
        now = start + Duration::from_millis(u64::from(i) * 10);
        let payload = i.to_string().into_bytes();
        oracle.on_app_send(now, &Bytes::copy_from_slice(&payload));
        let packet = data_packet(100 + i, &payload);
        oracle.on_wire_packet(
            Side::Sender,
            now,
            &packet,
            WireFate::Delivered {
                at: now + Duration::from_millis(1),
            },
        );
        oracle.on_packet_ingested(Side::Receiver, &packet);
        // the receiver goes deaf after the 10th send: nothing else delivers
        if i < 10 {
            oracle.on_app_deliver(now + LATENCY, now, &Bytes::copy_from_slice(&payload));
        }
    }
    oracle.on_app_send_closed(now);
    oracle.on_closed(Side::Sender, now + Duration::from_millis(20));
    oracle.on_closed(Side::Receiver, now + Duration::from_millis(30));
    let report = oracle.finish(now + Duration::from_millis(40), &stats(), &stats());
    assert!(
        hard_clauses(&report).contains(&Clause::Comp5),
        "90 consecutive undelivered sends must fire the stagnation bound: {report:?}"
    );
}

#[test]
fn disproportionate_decrypt_failures_breach_int_5_softly() {
    // in a corruption run, decrypt failures must scale with the corruption
    // rate; a receiver failing on most of the stream is key divergence
    let start = Instant::now();
    let fault = FaultModel {
        corruption: true,
        corruption_rate: 0.02,
        ..lossy()
    };
    let (oracle, now) = compliant_run(start, 5, fault);
    let (sender, mut receiver) = matching_stats(5);
    receiver.rx_decrypt_errors = 500; // ~0.02×5 expected; 500 is divergence
    let report = oracle.finish(now, &sender, &receiver);
    assert!(
        report
            .soft
            .iter()
            .any(|violation| violation.clause == Clause::Int5),
        "disproportionate decrypt failures must breach INT-5 softly: {report:?}"
    );
    assert!(
        !hard_clauses(&report).contains(&Clause::Int5),
        "the ratio clause is soft, not hard: {report:?}"
    );
}

#[test]
fn decrypt_failure_under_corruption_is_not_int_5() {
    // with a corruption fault model a decryption failure is legitimate
    // (a flipped ciphertext byte), so INT-5 does not apply
    let start = Instant::now();
    let fault = FaultModel {
        corruption: true,
        ..lossy()
    };
    let oracle = Oracle::new(params(start, fault));
    let mut receiver = stats();
    receiver.rx_decrypt_errors = 3;
    let report = oracle.finish(start, &stats(), &receiver);
    assert!(!hard_clauses(&report).contains(&Clause::Int5));
}

#[test]
fn duplicate_delivery_fires_int_2() {
    let start = Instant::now();
    let mut oracle = Oracle::new(params(start, lossy()));
    let payload = Bytes::from_static(b"only once");
    oracle.on_app_send(start, &payload);
    oracle.on_app_deliver(start + LATENCY, start, &payload);
    oracle.on_app_deliver(start + LATENCY + Duration::from_millis(1), start, &payload);
    let report = oracle.finish(start + LATENCY, &stats(), &stats());
    assert!(hard_clauses(&report).contains(&Clause::Int2));
}

#[test]
fn multi_packet_message_fires_int_3() {
    let start = Instant::now();
    let mut oracle = Oracle::new(params(start, lossy()));
    let mut packet = data_packet(7, b"fragment");
    if let Packet::Data(data) = &mut packet {
        data.message_loc = PacketLocation::FIRST;
    }
    oracle.on_wire_packet(Side::Sender, start, &packet, WireFate::Dropped);
    let report = oracle.finish(start, &stats(), &stats());
    assert!(hard_clauses(&report).contains(&Clause::Int3));
}

#[test]
fn out_of_order_delivery_fires_ord_1() {
    let start = Instant::now();
    let mut oracle = Oracle::new(params(start, lossy()));
    let first = Bytes::from_static(b"first");
    let second = Bytes::from_static(b"second");
    oracle.on_app_send(start, &first);
    oracle.on_app_send(start + Duration::from_millis(10), &second);
    // deliver the second send before the first
    oracle.on_app_deliver(start + LATENCY + Duration::from_millis(10), start, &second);
    oracle.on_app_deliver(start + LATENCY + Duration::from_millis(20), start, &first);
    let report = oracle.finish(start + LATENCY, &stats(), &stats());
    assert!(hard_clauses(&report).contains(&Clause::Ord1));
}

#[test]
fn early_delivery_fires_lat_1() {
    let start = Instant::now();
    let mut oracle = Oracle::new(params(start, lossy()));
    let payload = Bytes::from_static(b"too eager");
    oracle.on_app_send(start, &payload);
    // released at half the latency: a TSBPD violation
    oracle.on_app_deliver(start + LATENCY / 2, start, &payload);
    let report = oracle.finish(start + LATENCY, &stats(), &stats());
    assert!(hard_clauses(&report).contains(&Clause::Lat1));
}

#[test]
fn late_delivery_breaches_lat_2_softly() {
    let start = Instant::now();
    let mut oracle = Oracle::new(params(start, lossy()));
    let payload = Bytes::from_static(b"very late");
    oracle.on_app_send(start, &payload);
    oracle.on_app_deliver(start + LATENCY + Duration::from_secs(1), start, &payload);
    let report = oracle.finish(start + LATENCY, &stats(), &stats());
    assert!(report.soft.iter().any(|v| v.clause == Clause::Lat2));
    assert!(
        !hard_clauses(&report).contains(&Clause::Lat2),
        "LAT-2 is soft"
    );
}

#[test]
fn lossless_gap_fires_comp_3() {
    let start = Instant::now();
    let mut oracle = Oracle::new(params(start, FaultModel::default())); // lossless
    let delivered = Bytes::from_static(b"made it");
    let vanished = Bytes::from_static(b"vanished");
    oracle.on_app_send(start, &vanished);
    oracle.on_app_send(start + Duration::from_millis(10), &delivered);
    oracle.on_app_deliver(
        start + LATENCY + Duration::from_millis(10),
        start,
        &delivered,
    );
    let report = oracle.finish(start + LATENCY, &stats(), &stats());
    assert!(hard_clauses(&report).contains(&Clause::Comp3));
}

#[test]
fn stats_mismatch_fires_con_clauses() {
    let start = Instant::now();
    let (oracle, now) = compliant_run(start, 5, lossy());
    let (mut sender, mut receiver) = matching_stats(5);
    sender.tx_all_packets += 1; // phantom emission
    sender.tx_data += 2;
    sender.tx_unique_data = 2; // undercount
    receiver.rx_data += 3;
    let report = oracle.finish(now, &sender, &receiver);
    let clauses = hard_clauses(&report);
    assert!(clauses.contains(&Clause::Con1), "{clauses:?}");
    assert!(clauses.contains(&Clause::Con2), "{clauses:?}");
    assert!(clauses.contains(&Clause::Con3), "{clauses:?}");
    assert!(clauses.contains(&Clause::Con4), "{clauses:?}");
}

/// With D15 and D11 fixed, `tx_unique_data` must equal the originals on the
/// wire exactly: an overcount means a packet was counted without ever being
/// emitted — a hard CON-3 violation.
#[test]
fn unaccounted_enqueue_overcount_fires_con_3() {
    let start = Instant::now();
    let (oracle, now) = compliant_run(start, 5, lossy());
    let (mut sender, mut receiver) = matching_stats(5);
    sender.tx_unique_data += 1; // counted, never on the wire
    receiver.rx_unique_data += 1; // keep CON-5 balanced so only CON-3 fires
    let report = oracle.finish(now, &sender, &receiver);
    assert!(hard_clauses(&report).contains(&Clause::Con3), "{report:?}");
}

/// CON-5 (libsrt V-4, promoted with the D9/D11 fixes): the receiver counting
/// more admissions + drops than the sender uniquely sent means some packet
/// was counted twice — the D9 bug class, now a hard violation.
#[test]
fn cross_side_overcount_fires_con_5() {
    let start = Instant::now();
    let (oracle, now) = compliant_run(start, 5, lossy());
    let (sender, mut receiver) = matching_stats(5);
    receiver.rx_dropped_data += 1; // delivered 5 AND dropped 1 of 5 sent
    let report = oracle.finish(now, &sender, &receiver);
    assert!(hard_clauses(&report).contains(&Clause::Con5), "{report:?}");
}

/// With D22 fixed, `rx_retransmit_data` is an R-bit arrival count that
/// OVERLAPS `rx_unique_data` (a recovered first-copy is in both), so it no
/// longer participates in the CON-5 law: a run where every admission also
/// arrived retransmitted-flagged is balanced, not an overcount.
#[test]
fn retransmit_overlap_does_not_fire_con_5() {
    let start = Instant::now();
    let (oracle, now) = compliant_run(start, 5, lossy());
    let (sender, mut receiver) = matching_stats(5);
    receiver.rx_retransmit_data = 5; // all five first-copies were recoveries
    let report = oracle.finish(now, &sender, &receiver);
    assert!(
        !hard_clauses(&report).contains(&Clause::Con5),
        "overlapping retransmit arrivals are not an overcount: {report:?}"
    );
}

/// A shortfall on the receiver side is legitimate (in-flight tail, unheard
/// tail losses, orphan close) and must stay an observation, not a violation.
#[test]
fn cross_side_shortfall_is_an_observation() {
    let start = Instant::now();
    let (oracle, now) = compliant_run(start, 5, lossy());
    let (sender, mut receiver) = matching_stats(5);
    // one ingested original never admitted (e.g. undecryptable) and its
    // loss never learned: rx_data still counts it, the delivery law does not
    receiver.rx_unique_data -= 1;
    let report = oracle.finish(now, &sender, &receiver);
    assert!(
        !hard_clauses(&report).contains(&Clause::Con5),
        "a shortfall must not be a hard violation: {report:?}"
    );
    assert!(
        report.observations.iter().any(|o| o.tag == "CON-5"),
        "the shortfall must be observed: {report:?}"
    );
}

#[test]
fn missing_shutdown_fires_qui_2() {
    let start = Instant::now();
    let mut oracle = Oracle::new(params(start, lossy()));
    let payload = Bytes::from_static(b"data");
    oracle.on_app_send(start, &payload);
    oracle.on_app_deliver(start + LATENCY, start, &payload);
    oracle.on_app_send_closed(start + Duration::from_millis(10));
    oracle.on_closed(Side::Sender, start + Duration::from_millis(20));
    oracle.on_closed(Side::Receiver, start + Duration::from_millis(30));
    let report = oracle.finish(start + LATENCY, &stats(), &stats());
    assert!(hard_clauses(&report).contains(&Clause::Qui2));
}

#[test]
fn never_closing_fires_qui_1() {
    let start = Instant::now();
    let mut oracle = Oracle::new(params(start, lossy()));
    oracle.on_app_send_closed(start);
    // neither side ever reports closed
    let report = oracle.finish(start + Duration::from_secs(60), &stats(), &stats());
    assert!(
        hard_clauses(&report)
            .iter()
            .filter(|c| **c == Clause::Qui1)
            .count()
            >= 2
    );
}

#[test]
fn invented_data_fires_qui_4() {
    let start = Instant::now();
    let mut oracle = Oracle::new(params(start, lossy()));
    // one app send, two distinct original emissions
    oracle.on_app_send(start, &Bytes::from_static(b"one"));
    oracle.on_wire_packet(
        Side::Sender,
        start,
        &data_packet(100, b"one"),
        WireFate::Dropped,
    );
    oracle.on_wire_packet(
        Side::Sender,
        start,
        &data_packet(101, b"phantom"),
        WireFate::Dropped,
    );
    let report = oracle.finish(start, &stats(), &stats());
    assert!(hard_clauses(&report).contains(&Clause::Qui4));
}

#[test]
fn delivery_stall_fires_comp_5() {
    let start = Instant::now();
    let mut oracle = Oracle::new(params(start, lossy()));
    let first = Bytes::from_static(b"before the stall");
    let second = Bytes::from_static(b"after the stall");
    oracle.on_app_send(start, &first);
    oracle.on_app_send(start + Duration::from_millis(10), &second);
    oracle.on_app_deliver(start + LATENCY, start, &first);
    // the second delivery arrives 30s later despite being sent 10ms apart:
    // far beyond latency + drop window + tolerances
    oracle.on_app_deliver(start + Duration::from_secs(30), start, &second);
    let report = oracle.finish(start + Duration::from_secs(30), &stats(), &stats());
    assert!(hard_clauses(&report).contains(&Clause::Comp5));
}

#[test]
fn delivery_stall_fires_comp_5_without_tlpktdrop() {
    // since the D1 fix, tlpktdrop=off is quasi-reliable: delivery may lag by
    // retransmission rounds (16 × max(rtt, 1s) + latency + tolerances), but a
    // wedge beyond that bound is a hard violation, no longer an observation
    let start = Instant::now();
    let mut p = params(start, lossy());
    p.too_late_packet_drop = false;
    let mut oracle = Oracle::new(p);
    let first = Bytes::from_static(b"before the wedge");
    let second = Bytes::from_static(b"after the wedge");
    oracle.on_app_send(start, &first);
    oracle.on_app_send(start + Duration::from_millis(10), &second);
    oracle.on_app_deliver(start + LATENCY, start, &first);
    // 60s ≫ 16 × 1s + latency + tolerances with mean_rtt_hint unset
    oracle.on_app_deliver(start + Duration::from_secs(60), start, &second);
    let report = oracle.finish(start + Duration::from_secs(60), &stats(), &stats());
    assert!(hard_clauses(&report).contains(&Clause::Comp5));
}

#[test]
fn drop_request_without_tlpktdrop_fires_comp_4() {
    // abandoning data is exactly what the negotiated flag forbids: any
    // DropRequest on a tlpktdrop=off connection is a hard violation
    let start = Instant::now();
    let mut p = params(start, lossy());
    p.too_late_packet_drop = false;
    let mut oracle = Oracle::new(p);
    oracle.on_app_send(start, &Bytes::from_static(b"abandoned"));
    let drop_request = Packet::Control(ControlPacket {
        timestamp: TimeStamp::MIN,
        dest_sockid: SocketId(1),
        control_type: ControlTypes::new_drop_request(MsgNumber(0), SeqNumber(7)..SeqNumber(8)),
    });
    oracle.on_wire_packet(
        Side::Sender,
        start + Duration::from_secs(2),
        &drop_request,
        WireFate::Delivered {
            at: start + Duration::from_secs(2),
        },
    );
    let report = oracle.finish(start + Duration::from_secs(2), &stats(), &stats());
    assert!(hard_clauses(&report).contains(&Clause::Comp4));
}
