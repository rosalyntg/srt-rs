//! EXPERIMENT (branch-only): exhaustive model checking of the close phase with
//! stateright, wrapping the REAL `DuplexConnection` — not a re-model.
//!
//! # Thesis
//!
//! Deviation D15 (fixed in 4425fdf) was found by the DST only by luck of
//! seeds: the graceful receive-close gate dropped a Shutdown packet that the
//! peer-idle path had queued in the same timer pass. This model demonstrates
//! that a model checker finds that bug *exhaustively* at small bounds — every
//! interleaving of packet delivery, loss, and timer firing within the horizon
//! — and, after the fix, proves its absence within those same bounds.
//!
//! Build with `--features model-d15-regression` to compile the literal
//! pre-fix gate (see `status.rs`) and watch the checker produce a
//! counterexample trace; build without it to verify the shipped code.
//!
//! # Model shape
//!
//! State = two real `DuplexConnection`s + two in-flight packet bags + a
//! virtual clock. Actions:
//!
//! - `Deliver { to, idx }` — hand an in-flight packet to a side *now*. Since
//!   any in-flight packet may be chosen at any time, arbitrary reordering and
//!   arbitrary (finite) delay are both explored.
//! - `Drop { to, idx }` — the network loses that packet.
//! - `AdvanceTime` — move the global clock to the earliest next timer of any
//!   open side (never past the horizon). Timer math is the real code's; the
//!   model only chooses *when* to let time pass relative to deliveries.
//!
//! After every action the model "pumps" each open side exactly like the io
//! layers do (`drive()` in the DST, the srt-tokio loop in production):
//! drain `next_data`, drain `next_packet` onto the wire, then `check_timers`
//! — and it stops servicing a side the moment `is_open()` goes false. That
//! ordering is the io contract D15 abused: packets queued by `check_timers`
//! are only pumped on the *next* iteration, and only if the connection is
//! still open. At the close edge the model drains the real output queue to
//! record anything committed-but-never-pumped, by packet kind.
//!
//! # Properties
//!
//! - `P1` (always): close never discards a committed **Shutdown** — the
//!   protocol-obligation-bearing case; this is exactly the D15 class.
//! - `P2` (eventually, liveness configs only): both sides close within the
//!   horizon. No fairness is assumed: even the all-drops path must close via
//!   flush deadlines and the EXP/idle machinery, so this is bounded liveness,
//!   strictly stronger than "eventually under fair delivery". The horizon
//!   must accommodate the real orphan-close time: `check_peer_idle_timeout`
//!   is gated on `exp_count > 16`, and EXP fires every max(4·RTT+RTTVar+SYN,
//!   300ms), so a silent peer is detected only after ≈ 16×300ms ≈ 4.8s —
//!   `peer_idle_timeout` settings below that are ineffective (observation
//!   O3 in the experiment report).
//! - `S1` (sometimes, exhibit-only): close discards *any* committed packet.
//!   The shipped code still does this in two known shapes (findings F1/F2
//!   in the report: a same-pass sender-Shutdown after the receive-close, and
//!   a same-pass `ensure_alive` KeepAlive after close); the `sometimes`
//!   property makes the checker produce example traces without failing.
//!
//! # Time discretization
//!
//! The clock only ever jumps to `max(earliest next timer, now + 1ms)`. This
//! represents every schedule in which network events interleave arbitrarily
//! with timer events; schedules distinguished only by *unobserved* intermediate
//! instants are invisible to the sans-IO connection, which samples `now` only
//! when driven.
//!
//! # Known bounds
//!
//! In-flight packets per direction are capped at [`WIRE_CAP`]; emissions past
//! the cap are treated as network drops (every such trace has an
//! explicitly-dropped twin, so no behavior is lost — only some delivery
//! schedules for bursts wider than the cap). States are deduplicated on a
//! digest that excludes statistics (pure counters, never read back by
//! protocol logic) and the per-connection RNG (unused here: no encryption).

pub mod simulator;

use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    net::SocketAddr,
    time::{Duration, Instant},
};

use bytes::Bytes;
use srt_protocol::{
    connection::{Connection, ConnectionSettings, DuplexConnection},
    options::*,
    packet::*,
    protocol::handshake::Handshake,
};
use stateright::{Checker, Model, Property};

const LATENCY: Duration = Duration::from_millis(120); // flush timeout = 2x = 240ms
const PEER_IDLE: Duration = Duration::from_millis(300);
const WIRE_CAP: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Side {
    A,
    B,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum CloseAction {
    Deliver { to: Side, idx: usize },
    Drop { to: Side, idx: usize },
    AdvanceTime,
}

#[derive(Clone, Debug)]
struct CloseState {
    now: Instant,
    a: DuplexConnection,
    b: DuplexConnection,
    wire_to_a: Vec<Packet>,
    wire_to_b: Vec<Packet>,
    /// Set at a close edge if the real output queue still held committed
    /// packets the io layer would never send: (side, packet kinds).
    discarded_at_close: Option<(Side, String)>,
    /// Cached digest of every behavior-relevant field; `Hash`/`Eq` use only
    /// this, so semantically identical states deduplicate.
    fingerprint: u64,
}

impl CloseState {
    fn refingerprint(&mut self, start: Instant) {
        let mut h = DefaultHasher::new();
        (self.now - start).hash(&mut h);
        self.a.model_fingerprint().hash(&mut h);
        self.b.model_fingerprint().hash(&mut h);
        format!(
            "{:?}|{:?}|{:?}",
            self.wire_to_a, self.wire_to_b, self.discarded_at_close
        )
        .hash(&mut h);
        self.fingerprint = h.finish();
    }

    fn both_closed(&self) -> bool {
        !self.a.is_open() && !self.b.is_open()
    }

    fn discarded_shutdown(&self) -> bool {
        self.discarded_at_close
            .as_ref()
            .is_some_and(|(_, kinds)| kinds.contains("Shutdown"))
    }
}

impl PartialEq for CloseState {
    fn eq(&self, other: &Self) -> bool {
        self.fingerprint == other.fingerprint
    }
}
impl Eq for CloseState {}
impl Hash for CloseState {
    fn hash<H: Hasher>(&self, h: &mut H) {
        self.fingerprint.hash(h);
    }
}

struct ClosePhase {
    start: Instant,
    horizon: Duration,
    /// Give side A one data packet before its app stream closes.
    with_data: bool,
    /// Close B's app stream too (simultaneous bidirectional close).
    bidirectional_close: bool,
    /// Check bounded liveness (requires `horizon` to cover orphan close).
    check_liveness: bool,
}

fn settings(local: u32, remote: u32, start: Instant) -> ConnectionSettings {
    ConnectionSettings {
        remote: ([127, 0, 0, 1], 4000 + remote as u16).into(),
        remote_sockid: SocketId(remote),
        local_sockid: SocketId(local),
        socket_start_time: start,
        rtt: Duration::default(),
        init_seq_num: SeqNumber(1000),
        max_packet_size: PacketSize(1316),
        max_flow_size: PacketCount(8192),
        send_tsbpd_latency: LATENCY,
        recv_tsbpd_latency: LATENCY,
        cipher: None,
        stream_id: None,
        bandwidth: Default::default(),
        recv_buffer_size: PacketCount(8192),
        send_buffer_size: PacketCount(8192),
        // keep the statistics timer out of the model's way
        statistics_interval: Duration::from_secs(3600),
        peer_idle_timeout: PEER_IDLE,
        too_late_packet_drop: true,
        nak_report: true,
        snd_drop_delay: SenderDropDelay::default(),
        intensive_retransmission: false,
        peer_flags: SrtShakeFlags::SUPPORTED,
    }
}

fn kind_of(packet: &Packet) -> &'static str {
    match packet {
        Packet::Data(_) => "Data",
        Packet::Control(c) => match &c.control_type {
            ControlTypes::Shutdown => "Shutdown",
            ControlTypes::KeepAlive => "KeepAlive",
            ControlTypes::Ack(_) => "Ack",
            ControlTypes::Ack2(_) => "Ack2",
            ControlTypes::Nak(_) => "Nak",
            _ => "OtherControl",
        },
    }
}

impl ClosePhase {
    fn horizon(&self) -> Instant {
        self.start + self.horizon
    }

    /// Replicates the io contract (DST `drive()`, srt-tokio loop): a side is
    /// serviced only while open; packets queued during `check_timers` wait
    /// for the next pump. At a close edge, drain the real output queue to
    /// observe what the io layer would have silently discarded.
    fn pump(&self, s: &mut CloseState) {
        for side in [Side::A, Side::B] {
            let now = s.now;
            let (conn, wire_out) = match side {
                Side::A => (&mut s.a, &mut s.wire_to_b),
                Side::B => (&mut s.b, &mut s.wire_to_a),
            };
            if !conn.is_open() {
                continue;
            }
            while conn.next_data(now).is_some() {}
            while let Some((packet, _addr)) = conn.next_packet(now) {
                if wire_out.len() < WIRE_CAP {
                    wire_out.push(packet);
                }
                // beyond the cap the network drops it (see module docs)
            }
            let _next_timer = conn.check_timers(now);
            if !conn.is_open() {
                // close edge: anything still queued was committed by the
                // protocol but will never be pumped by the io layer
                let mut kinds = Vec::new();
                while let Some((packet, _)) = conn.next_packet(now) {
                    kinds.push(kind_of(&packet));
                }
                if !kinds.is_empty() && s.discarded_at_close.is_none() {
                    s.discarded_at_close = Some((side, kinds.join("+")));
                }
            }
        }
    }

    fn deliver(&self, s: &mut CloseState, to: Side, idx: usize) {
        let now = s.now;
        let (conn, wire) = match to {
            Side::A => (&mut s.a, &mut s.wire_to_a),
            Side::B => (&mut s.b, &mut s.wire_to_b),
        };
        let packet = wire.remove(idx);
        let from: SocketAddr = match to {
            Side::A => ([127, 0, 0, 1], 4002).into(),
            Side::B => ([127, 0, 0, 1], 4001).into(),
        };
        conn.handle_packet_input(now, Ok((packet, from)));
    }

    fn next_timer_target(&self, s: &CloseState) -> Option<Instant> {
        let mut next: Option<Instant> = None;
        for (conn, open) in [(&s.a, s.a.is_open()), (&s.b, s.b.is_open())] {
            if open {
                let t = conn.next_timer(s.now);
                next = Some(next.map_or(t, |n: Instant| n.min(t)));
            }
        }
        let target = next?.max(s.now + Duration::from_millis(1));
        (target <= self.horizon()).then_some(target)
    }
}

impl Model for ClosePhase {
    type State = CloseState;
    type Action = CloseAction;

    fn init_states(&self) -> Vec<CloseState> {
        let a_settings = settings(1, 2, self.start);
        let b_settings = ConnectionSettings {
            remote: ([127, 0, 0, 1], 4001).into(),
            remote_sockid: SocketId(1),
            local_sockid: SocketId(2),
            ..a_settings.clone()
        };
        let mut a = DuplexConnection::new(Connection {
            settings: a_settings,
            handshake: Handshake::Connector,
        });
        let b = DuplexConnection::new(Connection {
            settings: b_settings,
            handshake: Handshake::Connector,
        });

        let now = self.start;
        if self.with_data {
            a.handle_data_input(now, Some((now, Bytes::from_static(b"d15"))));
        }

        let mut state = CloseState {
            now,
            a,
            b,
            wire_to_a: Vec::new(),
            wire_to_b: Vec::new(),
            discarded_at_close: None,
            fingerprint: 0,
        };
        // the scenario under study: A's application closes its stream
        state.a.handle_data_input(now, None);
        if self.bidirectional_close {
            state.b.handle_data_input(now, None);
        }
        self.pump(&mut state);
        state.refingerprint(self.start);
        vec![state]
    }

    fn actions(&self, state: &CloseState, actions: &mut Vec<CloseAction>) {
        if state.both_closed() {
            return; // terminal
        }
        for (wire, to, open) in [
            (&state.wire_to_a, Side::A, state.a.is_open()),
            (&state.wire_to_b, Side::B, state.b.is_open()),
        ] {
            if open {
                for idx in 0..wire.len() {
                    actions.push(CloseAction::Deliver { to, idx });
                    actions.push(CloseAction::Drop { to, idx });
                }
            }
        }
        if self.next_timer_target(state).is_some() {
            actions.push(CloseAction::AdvanceTime);
        }
    }

    fn next_state(&self, last: &CloseState, action: CloseAction) -> Option<CloseState> {
        let mut s = last.clone();
        match action {
            CloseAction::Deliver { to, idx } => self.deliver(&mut s, to, idx),
            CloseAction::Drop { to, idx } => {
                match to {
                    Side::A => s.wire_to_a.remove(idx),
                    Side::B => s.wire_to_b.remove(idx),
                };
            }
            CloseAction::AdvanceTime => {
                s.now = self.next_timer_target(&s)?;
            }
        }
        self.pump(&mut s);
        s.refingerprint(self.start);
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        let mut properties = vec![
            // P1 — the D15 class: a committed Shutdown is a protocol
            // obligation and must never be destroyed by close
            Property::<Self>::always("close never discards a committed Shutdown", |_, s| {
                !s.discarded_shutdown()
            }),
            // S1 — exhibit-only: the strict invariant (no packet of any kind
            // discarded). Known residual violations F1/F2; `sometimes` makes
            // the checker produce example traces without failing the run.
            Property::<Self>::sometimes("close discards some committed packet", |_, s| {
                s.discarded_at_close.is_some()
            }),
        ];
        if self.check_liveness {
            properties.push(Property::<Self>::eventually(
                "both sides close within the horizon",
                |_, s| s.both_closed(),
            ));
        }
        properties
    }
}

fn summarize(path: stateright::Path<CloseState, CloseAction>) -> String {
    let rows = path.into_vec();
    let t0 = rows[0].0.now;
    let mut out = String::new();
    for (i, (state, action)) in rows.into_iter().enumerate() {
        out.push_str(&format!(
            "  step {i:3}: t=+{:>4}ms  A(open={} out_to_B={}) B(open={} out_to_A={}) discarded={:?}  -> {:?}\n",
            state.now.saturating_duration_since(t0).as_millis(),
            state.a.is_open(),
            state.wire_to_b.len(),
            state.b.is_open(),
            state.wire_to_a.len(),
            state.discarded_at_close,
            action,
        ));
    }
    out
}

struct RunResult {
    shutdown_discard: Option<String>,
    any_discard: Option<String>,
    liveness_ce: Option<String>,
}

fn run(model: ClosePhase, label: &str) -> RunResult {
    let begin = Instant::now();
    let check_liveness = model.check_liveness;
    let checker = model.checker().threads(4).spawn_bfs().join();
    let elapsed = begin.elapsed();
    let shutdown_discard = checker
        .discovery("close never discards a committed Shutdown")
        .map(summarize);
    let any_discard = checker
        .discovery("close discards some committed packet")
        .map(summarize);
    let liveness_ce = if check_liveness {
        checker
            .discovery("both sides close within the horizon")
            .map(summarize)
    } else {
        None
    };
    println!(
        "[{label}] states={} unique={} max_depth={} wall={elapsed:.2?} \
         P1(shutdown-discard)={} S1(any-discard-example)={} P2(liveness-ce)={}",
        checker.state_count(),
        checker.unique_state_count(),
        checker.max_depth(),
        shutdown_discard.is_some(),
        any_discard.is_some(),
        liveness_ce.is_some(),
    );
    RunResult {
        shutdown_discard,
        any_discard,
        liveness_ce,
    }
}

/// With the pre-fix gate compiled in, the checker must rediscover D15: the
/// peer-idle path queues a Shutdown and the graceful close discards it.
#[cfg(feature = "model-d15-regression")]
#[test]
fn d15_regression_is_rediscovered_exhaustively() {
    let result = run(
        ClosePhase {
            start: Instant::now(),
            horizon: Duration::from_secs(6),
            with_data: false,
            bidirectional_close: false,
            check_liveness: false,
        },
        "PRE-FIX gate, unidirectional, no data, 6s",
    );
    let trace = result
        .shutdown_discard
        .expect("the model checker must rediscover D15 as a P1 counterexample");
    println!("D15 counterexample:\n{trace}");
}

/// With the shipped code, the same bounds verify P1 exhaustively, and both
/// sides provably close within the horizon on every path (no fairness).
#[cfg(not(feature = "model-d15-regression"))]
#[test]
fn unidirectional_close_verifies_no_shutdown_discard_and_liveness() {
    let result = run(
        ClosePhase {
            start: Instant::now(),
            horizon: Duration::from_secs(6),
            with_data: false,
            bidirectional_close: false,
            check_liveness: true,
        },
        "FIXED, unidirectional, no data, 6s, liveness",
    );
    if let Some(t) = &result.shutdown_discard {
        panic!("unexpected D15-class discovery:\n{t}");
    }
    if let Some(t) = &result.liveness_ce {
        panic!("liveness counterexample (horizon too short, or a real stall):\n{t}");
    }
}

/// Finding F1, FIXED: `check_timers` now runs every queueing step before any
/// close-capable check, so a simultaneous bidirectional close can no longer
/// destroy a committed Shutdown. The model exhaustively verifies the fix in
/// the configuration that used to exhibit it (and is the permanent regression
/// guard for the close-ordering class, alongside the unit test in
/// tests/shutdown_flush.rs).
#[cfg(not(feature = "model-d15-regression"))]
#[test]
fn bidirectional_close_never_discards_a_shutdown() {
    let result = run(
        ClosePhase {
            start: Instant::now(),
            horizon: Duration::from_secs(2),
            with_data: true,
            bidirectional_close: true,
            check_liveness: false,
        },
        "FIXED, bidirectional, 1 data packet, 2s",
    );
    if let Some(t) = &result.shutdown_discard {
        panic!("F1-class regression — a committed Shutdown was discarded:\n{t}");
    }
}

/// Finding F2, FIXED by the same ordering invariant as F1: `ensure_alive`
/// now runs among the queueing steps, before any close-capable check, so no
/// packet is ever queued after a close decision — structurally, since every
/// `connection = Closed` transition lives in the close-capable checks that
/// `check_timers` runs last. The exhaustive obligation here is P1: no
/// committed Shutdown is ever discarded. A discard of routine chatter (ACK,
/// KeepAlive) can still legitimately occur on dead-wire paths via the drain
/// DEADLINE arm, which closes unconditionally so an unreachable peer cannot
/// hold the connection open forever — the model exhibits exactly that (an
/// Ack queued at B\'s 2s deadline with every A→B packet dropped), which is
/// bounded-close working as designed, not an F2 regression.
///
/// Heavy exhaustive configuration (~13.7M states; ~80s release, ~4min
/// debug) — `#[ignore]`d by default and run by the `stateright-heavy` CI
/// job via `--ignored`.
#[cfg(not(feature = "model-d15-regression"))]
#[test]
#[ignore = "heavy: ~13.7M states; run by the stateright-heavy CI lane"]
fn no_shutdown_is_ever_discarded_exhaustive() {
    let result = run(
        ClosePhase {
            start: Instant::now(),
            horizon: Duration::from_secs(2),
            with_data: true,
            bidirectional_close: false,
            check_liveness: false,
        },
        "FIXED, unidirectional, 1 data packet, 2s",
    );
    if let Some(t) = &result.shutdown_discard {
        panic!("D15/F1-class regression — a committed Shutdown was discarded:\n{t}");
    }
}
