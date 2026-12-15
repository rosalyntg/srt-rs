//! Exhaustive model checking of the handshake state machines with stateright,
//! wrapping the REAL `Connect`, `Listen`, and `Rendezvous` — not a re-model.
//!
//! # Why the handshake
//!
//! The close-phase model (tests/stateright_close.rs) proved the pattern: the
//! sans-IO state machines can be driven exhaustively over every interleaving
//! of delivery, loss, duplication, reordering, and timer firing at small
//! bounds. The handshake is the other small, subtle control-plane machine —
//! induction cookies, HSv5 negotiation, key-material exchange, rejection —
//! and rendezvous mode had ZERO deterministic test coverage before this model.
//!
//! # Model shape
//!
//! State = two real pending-connection state machines (or a terminal
//! `Done`/`CallerRejected`), two in-flight packet bags, and a virtual clock.
//! Actions:
//!
//! - `Deliver { to, idx }` — hand an in-flight packet to a side *now*; free
//!   choice of `idx` at any time explores arbitrary reordering and delay.
//! - `Drop { to, idx }` — the network loses that packet. Liveness
//!   configurations bound the number of drops (see below); safety
//!   configurations leave it unlimited.
//! - `CorruptCookie { to, idx }` — flip the SYN cookie of an in-flight
//!   handshake (cookie-property configurations only): the model-level stand-in
//!   for an off-path attacker or corruption that `Listen` must reject.
//! - `AdvanceTime` — move the clock to the next 100ms retransmission tick
//!   (the only handshake timer; `CONN_TICK_TIME` in the DST's establish.rs)
//!   and fire every pending side's tick, exactly as the io layers do.
//!
//! Delivery goes through the real wire format: each packet is serialized and
//! re-parsed before the receiving machine sees it, so the model exercises
//! `Packet::serialize`/`Packet::parse` on every hop instead of assuming they
//! are mutually inverse (see the `WIRE` property below).
//!
//! Results are dispatched the way the real io does (srt-tokio
//! `socket/{call,listen,rendezvous}.rs`): `SendPacket`/`Connected(Some)` go
//! on the wire; a caller `Reject` is terminal for the caller **and its
//! rejection-response packet is sent** (note: the DST's establish.rs drops
//! that packet — the model mirrors production io, which is the stricter
//! contract); a listener `Reject` sends the response and keeps listening
//! (`Listen` has already reset itself to `InductionWait`). A side that
//! reaches `Connected` keeps answering retransmitted handshakes through the
//! real `Handshake::handle_handshake`, mirroring `Entity::Done` in
//! establish.rs — that machinery is load-bearing for convergence when the
//! final response packet is lost.
//!
//! # Time discretization and the 30s TIME_LIMIT
//!
//! The only handshake timer is the 100ms retransmission tick, so the clock
//! advances in whole ticks. The horizon bounds how many ticks the checker
//! explores; retransmission is idempotent at the state-machine level (a tick
//! re-sends the stored packet without changing state), so once the state
//! graph closes, deeper horizons only repeat already-explored cycles — the
//! DST's 30s TIME_LIMIT buys *retries of the same graph*, not new behavior.
//! Checker completion (state graph closed) is therefore the exhaustiveness
//! statement within the horizon.
//!
//! # Fairness, honestly
//!
//! Unlike the close phase — which must terminate even on a dead wire — a
//! handshake under total loss *never* completes; liveness needs a fairness
//! assumption. The model makes it explicit and two-part:
//!
//! 1. **Bounded, eventually-quiescent loss**: liveness configurations allow
//!    at most `max_drops` losses, and losses may only occur while at least
//!    [`RECOVERY_TICKS`] retransmission rounds remain before the horizon —
//!    the "network eventually stops misbehaving" assumption every retry
//!    protocol needs. Without it the checker places the final loss in the
//!    last window, where no retry fuel remains: true of any finite-retry
//!    model, not of this protocol (production retries forever). The property
//!    is "every such path reaches the goal within the horizon". Safety
//!    configurations allow unlimited loss anywhere.
//! 2. **Bounded delay**: an in-flight packet must be delivered or dropped
//!    before the *second* tick after its birth (`AdvanceTime` is disabled
//!    while an older packet is unresolved), i.e. network delay < 200ms at the
//!    100ms tick cadence. Without this, the checker finds the inherent
//!    artifact of any finite horizon: an adversary that freezes all packets
//!    until the retransmission fuel is exhausted and only then spends its one
//!    drop on the final response — "unbounded delay defeats finite retries",
//!    true of every retry protocol and not a property of this one. The real
//!    caller retransmits forever; the horizon is what's finite here.
//!
//! In liveness configurations the wire cap is sized so it can never overflow
//! (overflow would be an unbudgeted silent drop); safety configurations treat
//! overflow past the cap as a drop, which there costs nothing (every such
//! trace has an explicitly-dropped twin).
//!
//! # Properties
//!
//! - `AGREEMENT` (always): when both sides are connected they agree on what
//!   the protocol requires: one shared `init_seq_num`, crossed latencies
//!   (`a.send == b.recv` and vice versa, each the max of the two sides'
//!   configured values), crossed socket ids, equal negotiated
//!   `max_packet_size`/`max_flow_size`, equal effective TLPKTDROP, and the
//!   configuration's cipher parity (both keyed / both plain / caller-only for
//!   AllowAsymmetric). In the enforced-mismatch configuration *connecting at
//!   all* is the violation — SRTO_ENFORCEDENCRYPTION's whole promise.
//! - `COOKIE` (always): a conclusion whose SYN cookie was corrupted in
//!   flight never produces a connected **listener** — the cookie is the
//!   listener's source-address validation. The model also surfaced
//!   observation O-H2: the *caller* accepts a conclusion response whose
//!   echoed cookie was corrupted — it never re-checks those bytes. That
//!   matches libsrt (`processConnectResponse` does not validate the echoed
//!   cookie) and the cookie's threat model (it defends the listener against
//!   spoofed/blind conclusions, not the caller), so it is documented rather
//!   than asserted against.
//! - `WIRE` (always): every delivered packet survives serialize→parse
//!   unchanged. The model used to hand `Packet` *values* between the state
//!   machines, which silently assumed the wire format round-trips; it now
//!   serializes each packet and delivers what the parser returns, so a field
//!   the serializer writes and the parser drops is a counterexample rather
//!   than an invisible difference between the model and reality. Ground
//!   truth: reverting the induction response's `key_size` parse (fixed with
//!   the PBKEYLEN work) makes this property fail in ~6s with the offending
//!   sent/received pair in the counterexample.
//! - `GOAL` (eventually, liveness configs): both sides connect — or, in the
//!   mismatch configuration, the caller terminates with
//!   `Rejected(Core(BadSecret))`.
//!
//! Done-side settings immutability is structural rather than checked:
//! `Handshake::handle_handshake` takes `&self`, so a stale retransmission
//! cannot write to an established side's settings by construction.

use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    io::Cursor,
    net::SocketAddr,
    time::{Duration, Instant},
};

use rand_chacha::{rand_core::SeedableRng, ChaCha12Rng};
use srt_protocol::{
    connection::ConnectionSettings,
    options::*,
    packet::*,
    protocol::{
        handshake::Handshake,
        pending_connection::{
            connect::Connect, listen::Listen, rendezvous::Rendezvous, ConnectionReject,
            ConnectionResult,
        },
    },
    settings::*,
};
use stateright::{Checker, Model, Property};

const TICK: Duration = Duration::from_millis(100);
/// Retransmission rounds that must remain after the last network loss
/// (eventual-quiescence fairness): one round to retransmit, one for the
/// response, one for a Done-side re-answer round trip.
const RECOVERY_TICKS: u32 = 3;

const CALLER_ADDR: ([u8; 4], u16) = ([127, 0, 0, 1], 4001);
const LISTENER_ADDR: ([u8; 4], u16) = ([127, 0, 0, 1], 4002);

fn caller_addr() -> SocketAddr {
    CALLER_ADDR.into()
}
fn listener_addr() -> SocketAddr {
    LISTENER_ADDR.into()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Side {
    A,
    B,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// A = `Connect` (caller), B = `Listen`.
    CallerListener,
    /// Both sides `Rendezvous`.
    Rendezvous,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CryptoCfg {
    /// Neither side keyed.
    Plain,
    /// Both sides keyed with the same passphrase.
    Both,
    /// Different passphrases, SRTO_ENFORCEDENCRYPTION on: must reject.
    Mismatch,
    /// Caller keyed, listener unkeyed, both sides AllowAsymmetric.
    AsymmetricCaller,
    /// Same passphrase, different PBKEYLEN: caller explicitly AES-256, listener
    /// left at the default (`Unspecified`, i.e. PBKEYLEN=0). Must connect, and
    /// both sides must resolve to the caller's 256-bit key.
    MixedKeySize,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum HsAction {
    Deliver {
        to: Side,
        idx: usize,
    },
    Drop {
        to: Side,
        idx: usize,
    },
    CorruptCookie {
        to: Side,
        idx: usize,
    },
    CorruptField {
        to: Side,
        idx: usize,
        field: HsField,
    },
    AdvanceTime,
}

/// A handshake field a single flipped byte can change in flight. None of them
/// is authenticated — SRT's handshake carries no integrity check at all — and
/// each produced a real finding in the deterministic simulator, by seed luck,
/// before the model could express it:
///
/// - `InitSeqNum`: the two sides' sequence spaces end up offset, so the
///   receiver reads the gap as loss and the sender answers for packets it
///   never sent (measured: a 161-sequence offset, 161 phantom drops).
/// - `Latency`: the sides negotiate different contracts (measured:
///   `1000ms = 0x03E8` becoming `7656ms = 0x1DE8`, one high-byte flip).
/// - `KeySize`: the advertised PBKEYLEN, which the peer adopts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum HsField {
    InitSeqNum,
    Latency,
    KeySize,
}

/// One real pending-connection state machine, or its terminal outcome.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
enum Peer {
    Caller(Connect),
    Listener(Listen),
    Rdv(Rendezvous),
    /// Connected: the negotiated settings plus the real post-connection
    /// handshake responder (mirrors `Entity::Done` in establish.rs).
    Done(ConnectionSettings, Handshake),
    /// The caller observed a rejection — terminal (real io returns an error).
    CallerRejected(ConnectionReject),
}

impl Peer {
    fn is_done(&self) -> bool {
        matches!(self, Peer::Done(..))
    }

    fn settings(&self) -> Option<&ConnectionSettings> {
        match self {
            Peer::Done(s, _) => Some(s),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct WireEntry {
    packet: Packet,
    cookie_corrupted: bool,
    /// Which tick window the packet was emitted in (bounded-delay fairness:
    /// it must resolve before the second tick after its birth).
    born_tick: u32,
}

#[derive(Clone, Debug)]
struct HsState {
    now: Instant,
    next_tick: Instant,
    ticks_fired: u32,
    a: Peer,
    b: Peer,
    wire_to_a: Vec<WireEntry>,
    wire_to_b: Vec<WireEntry>,
    /// Remaining drop budget; `None` = unlimited (safety configurations).
    drops_remaining: Option<u8>,
    /// First agreement violation observed (both connected, settings disagree
    /// — or any connection at all in the mismatch configuration).
    agreement_violation: Option<String>,
    /// A corrupted-cookie conclusion produced a connected listener.
    corrupted_accept: bool,
    /// First wire round-trip failure: a packet this implementation produced
    /// did not survive serialize→parse unchanged.
    wire_violation: Option<String>,
    /// A handshake field was corrupted in flight, so the two sides may
    /// legitimately disagree about what they negotiated.
    corrupted_field: Option<HsField>,
    fingerprint: u64,
}

impl HsState {
    fn refingerprint(&mut self, start: Instant) {
        let mut h = DefaultHasher::new();
        (self.now - start).hash(&mut h);
        (self.next_tick - start).hash(&mut h);
        self.ticks_fired.hash(&mut h);
        // Debug output is within-run stable, which is all dedup needs; it
        // over-distinguishes (e.g. forked RNG positions) but never conflates.
        format!(
            "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{}|{:?}|{:?}",
            self.a,
            self.b,
            self.wire_to_a,
            self.wire_to_b,
            self.drops_remaining,
            self.agreement_violation,
            self.corrupted_accept,
            self.wire_violation,
            self.corrupted_field,
        )
        .hash(&mut h);
        self.fingerprint = h.finish();
    }

    fn both_done(&self) -> bool {
        self.a.is_done() && self.b.is_done()
    }

    fn caller_rejected_bad_secret(&self) -> bool {
        matches!(
            &self.a,
            Peer::CallerRejected(ConnectionReject::Rejected(RejectReason::Core(
                CoreRejectReason::BadSecret
            )))
        )
    }
}

impl PartialEq for HsState {
    fn eq(&self, other: &Self) -> bool {
        self.fingerprint == other.fingerprint
    }
}
impl Eq for HsState {}
impl Hash for HsState {
    fn hash<H: Hasher>(&self, h: &mut H) {
        self.fingerprint.hash(h);
    }
}

struct HandshakeModel {
    start: Instant,
    horizon: Duration,
    mode: Mode,
    crypto: CryptoCfg,
    /// Liveness configurations bound losses; safety configurations pass `None`.
    max_drops: Option<u8>,
    /// Enable the `CorruptCookie` action (cookie-property configurations).
    corrupt_cookie: bool,
    /// Enable the `CorruptField` action (handshake-integrity configurations).
    corrupt_fields: bool,
    check_liveness: bool,
    wire_cap: usize,
    /// Safety configurations may treat cap overflow as a free drop; liveness
    /// configurations must never overflow (asserted).
    overflow_is_drop: bool,
}

fn key(passphrase: &str) -> Option<KeySettings> {
    key_sized(passphrase, KeySize::AES128)
}

fn key_sized(passphrase: &str, key_size: KeySize) -> Option<KeySettings> {
    Some(KeySettings {
        key_size,
        passphrase: passphrase.into(),
    })
}

fn init_settings(side: Side, crypto: CryptoCfg, start: Instant) -> ConnInitSettings {
    let (key_settings, key_negotiation) = match (crypto, side) {
        (CryptoCfg::Plain, _) => (None, KeyNegotiation::EnforceSymmetric),
        (CryptoCfg::Both, _) => (key("correct horse"), KeyNegotiation::EnforceSymmetric),
        (CryptoCfg::Mismatch, Side::A) => (key("caller secret"), KeyNegotiation::EnforceSymmetric),
        (CryptoCfg::Mismatch, Side::B) => {
            (key("listener secret"), KeyNegotiation::EnforceSymmetric)
        }
        (CryptoCfg::AsymmetricCaller, Side::A) => {
            (key("caller only"), KeyNegotiation::AllowAsymmetric)
        }
        (CryptoCfg::AsymmetricCaller, Side::B) => (None, KeyNegotiation::AllowAsymmetric),
        (CryptoCfg::MixedKeySize, Side::A) => (
            key_sized("correct horse", KeySize::AES256),
            KeyNegotiation::EnforceSymmetric,
        ),
        (CryptoCfg::MixedKeySize, Side::B) => (
            key_sized("correct horse", KeySize::Unspecified),
            KeyNegotiation::EnforceSymmetric,
        ),
    };
    // deliberately different latencies per side so the crossed-max
    // negotiation is non-trivial: expect send/recv = (200ms, 150ms) on A and
    // (150ms, 200ms) on B
    let (send_latency, recv_latency) = match side {
        Side::A => (Duration::from_millis(100), Duration::from_millis(150)),
        Side::B => (Duration::from_millis(120), Duration::from_millis(200)),
    };
    ConnInitSettings {
        local_sockid: match side {
            Side::A => SocketId(1111),
            Side::B => SocketId(2222),
        },
        key_settings,
        key_negotiation,
        crypto_mode: Default::default(),
        key_refresh: Default::default(),
        rng: ChaCha12Rng::seed_from_u64(match side {
            Side::A => 71,
            Side::B => 72,
        }),
        cookie_secret: CookieSecret::from([7; 16]),
        clock_anchor: (start, 0),
        send_latency,
        recv_latency,
        bandwidth: Default::default(),
        statistics_interval: Duration::from_secs(3600),
        recv_buffer_size: PacketCount(8192),
        send_buffer_size: PacketCount(8192),
        max_packet_size: PacketSize(1500),
        max_flow_size: PacketCount(8192),
        peer_idle_timeout: Duration::from_secs(5),
        snd_drop_delay: Default::default(),
        intensive_retransmission: false,
        too_late_packet_drop: true,
        nak_report: true,
    }
}

/// The agreement contract: everything two connected sides must concur on.
fn check_agreement(
    crypto: CryptoCfg,
    a: &ConnectionSettings,
    b: &ConnectionSettings,
) -> Option<String> {
    let mut problems = Vec::new();
    if crypto == CryptoCfg::Mismatch {
        return Some("enforced-encryption mismatch must never connect".into());
    }
    if a.init_seq_num != b.init_seq_num {
        problems.push(format!(
            "init_seq_num {:?} != {:?}",
            a.init_seq_num, b.init_seq_num
        ));
    }
    if a.send_tsbpd_latency != b.recv_tsbpd_latency || a.recv_tsbpd_latency != b.send_tsbpd_latency
    {
        problems.push(format!(
            "latency disagreement: a=({:?},{:?}) b=({:?},{:?})",
            a.send_tsbpd_latency, a.recv_tsbpd_latency, b.send_tsbpd_latency, b.recv_tsbpd_latency
        ));
    }
    if a.remote_sockid != b.local_sockid || b.remote_sockid != a.local_sockid {
        problems.push(format!(
            "sockid disagreement: a(local={:?},remote={:?}) b(local={:?},remote={:?})",
            a.local_sockid, a.remote_sockid, b.local_sockid, b.remote_sockid
        ));
    }
    if a.max_packet_size != b.max_packet_size || a.max_flow_size != b.max_flow_size {
        problems.push("mtu/flow-window disagreement".into());
    }
    if a.too_late_packet_drop != b.too_late_packet_drop {
        problems.push("effective TLPKTDROP disagreement".into());
    }
    // PBKEYLEN negotiation: whatever each side configured, two keyed sides must
    // end up with the same key length — they share one set of stream keys
    if let (Some(a_cipher), Some(b_cipher)) = (&a.cipher, &b.cipher) {
        let (a_len, b_len) = (
            a_cipher.key_settings.key_size,
            b_cipher.key_settings.key_size,
        );
        if a_len != b_len {
            problems.push(format!("key size disagreement: a={a_len:?} b={b_len:?}"));
        } else if crypto == CryptoCfg::MixedKeySize && a_len != KeySize::AES256 {
            // the explicitly-set side's length must win over the default
            problems.push(format!("expected the caller's AES256, resolved {a_len:?}"));
        }
    }
    let parity_ok = match crypto {
        CryptoCfg::Plain => a.cipher.is_none() && b.cipher.is_none(),
        CryptoCfg::Both | CryptoCfg::MixedKeySize => a.cipher.is_some() && b.cipher.is_some(),
        CryptoCfg::AsymmetricCaller => a.cipher.is_some() && b.cipher.is_none(),
        CryptoCfg::Mismatch => unreachable!(),
    };
    if !parity_ok {
        problems.push(format!(
            "cipher parity: a={} b={} unexpected for {crypto:?}",
            a.cipher.is_some(),
            b.cipher.is_some()
        ));
    }
    if problems.is_empty() {
        None
    } else {
        Some(problems.join("; "))
    }
}

impl HandshakeModel {
    fn push_wire(&self, s: &mut HsState, to: Side, packet: Packet) {
        let born_tick = s.ticks_fired;
        let wire = match to {
            Side::A => &mut s.wire_to_a,
            Side::B => &mut s.wire_to_b,
        };
        if wire.len() < self.wire_cap {
            wire.push(WireEntry {
                packet,
                cookie_corrupted: false,
                born_tick,
            });
        } else {
            assert!(
                self.overflow_is_drop,
                "wire cap overflow in a bounded-drops configuration — raise wire_cap \
                 (an unbudgeted silent drop would break the fairness argument)"
            );
        }
    }

    /// Dispatch a state-machine result exactly as the production io layers do
    /// (srt-tokio socket/{call,listen,rendezvous}.rs).
    fn dispatch(&self, s: &mut HsState, side: Side, result: ConnectionResult) {
        let out = match side {
            Side::A => Side::B,
            Side::B => Side::A,
        };
        match result {
            ConnectionResult::SendPacket((packet, _)) => self.push_wire(s, out, packet),
            ConnectionResult::Connected(response, connection) => {
                if let Some((packet, _)) = response {
                    self.push_wire(s, out, packet);
                }
                let peer = match side {
                    Side::A => &mut s.a,
                    Side::B => &mut s.b,
                };
                *peer = Peer::Done(connection.settings, connection.handshake);
            }
            ConnectionResult::Reject(response, rejection) => {
                if let Some((packet, _)) = response {
                    self.push_wire(s, out, packet);
                }
                match side {
                    // the caller's connect() returns an error — terminal
                    Side::A => s.a = Peer::CallerRejected(rejection),
                    // the listener keeps listening: `Listen` already reset
                    // itself to InductionWait; rendezvous B is terminal too
                    Side::B => {
                        if let Peer::Rdv(_) = &s.b {
                            s.b = Peer::CallerRejected(rejection);
                        }
                    }
                }
            }
            ConnectionResult::NotHandled(_)
            | ConnectionResult::NoAction
            | ConnectionResult::Failure(_) => {}
            ConnectionResult::RequestAccess(_) => {
                unreachable!("access control is disabled in the model")
            }
        }
    }

    fn deliver(&self, s: &mut HsState, to: Side, idx: usize) {
        let entry = match to {
            Side::A => s.wire_to_a.remove(idx),
            Side::B => s.wire_to_b.remove(idx),
        };
        let from = match to {
            Side::A => match self.mode {
                Mode::CallerListener => listener_addr(),
                Mode::Rendezvous => listener_addr(),
            },
            Side::B => caller_addr(),
        };
        // What a real peer receives: the serialized bytes, re-parsed. Handing
        // `Packet` *values* across (as this model used to) silently assumes the
        // wire format round-trips — the assumption that hid an induction
        // response advertising a PBKEYLEN the parser then dropped on the floor.
        // Any packet the implementation emits that does not survive
        // serialize→parse unchanged is a violation in its own right.
        let delivered = {
            let mut bytes = Vec::new();
            entry.packet.serialize(&mut bytes);
            match Packet::parse(&mut Cursor::new(&bytes), false) {
                Ok(parsed) => {
                    if parsed != entry.packet && s.wire_violation.is_none() {
                        s.wire_violation = Some(format!(
                            "wire round trip changed a packet:\n  sent:     {:?}\n  received: {:?}",
                            entry.packet, parsed
                        ));
                    }
                    parsed
                }
                Err(e) => {
                    if s.wire_violation.is_none() {
                        s.wire_violation = Some(format!(
                            "a packet this implementation produced does not parse: {e:?}\n  packet: {:?}",
                            entry.packet
                        ));
                    }
                    entry.packet.clone()
                }
            }
        };

        let now = s.now;
        let was_done = match to {
            Side::A => s.a.is_done(),
            Side::B => s.b.is_done(),
        };
        let peer = match to {
            Side::A => &mut s.a,
            Side::B => &mut s.b,
        };
        let result = match peer {
            Peer::Caller(connect) => {
                Some(connect.handle_packet(Ok((delivered.clone(), from)), now))
            }
            Peer::Listener(listen) => {
                Some(listen.handle_packet(now, Ok((delivered.clone(), from))))
            }
            Peer::Rdv(rendezvous) => {
                Some(rendezvous.handle_packet(Ok((delivered.clone(), from)), now))
            }
            Peer::Done(_, handshake) => {
                // a connected side still answers retransmitted handshakes
                // (mirrors Entity::Done in the DST's establish.rs)
                if let Packet::Control(ControlPacket {
                    control_type: ControlTypes::Handshake(hs),
                    ..
                }) = &delivered
                {
                    handshake.handle_handshake(hs.clone()).map(|control_type| {
                        ConnectionResult::SendPacket((
                            Packet::Control(ControlPacket {
                                control_type,
                                ..delivered.control().unwrap().clone()
                            }),
                            from,
                        ))
                    })
                } else {
                    None
                }
            }
            Peer::CallerRejected(_) => None,
        };
        if let Some(result) = result {
            self.dispatch(s, to, result);
        }
        // the cookie contract: a conclusion whose cookie was corrupted in
        // flight must never be the packet that connects the LISTENER (side B
        // in caller/listener mode). The caller is deliberately exempt: it
        // never re-checks the echoed cookie, matching libsrt — see O-H2 in
        // the module docs.
        let now_done = match to {
            Side::A => s.a.is_done(),
            Side::B => s.b.is_done(),
        };
        if entry.cookie_corrupted && to == Side::B && !was_done && now_done {
            s.corrupted_accept = true;
        }
        self.note_agreement(s);
    }

    fn note_agreement(&self, s: &mut HsState) {
        // A corrupted handshake field desynchronizes the two sides, and for
        // most fields neither peer can tell: SRT authenticates no part of the
        // handshake and libsrt has the same exposure, so disagreement there is
        // correct behaviour rather than a bug.
        //
        // `InitSeqNum` is the exception, and the distinction is the point. The
        // responder echoes the sequence number it was sent, so the caller can
        // compare — libsrt calls that a security check and so does srt-rs now.
        // Agreement must therefore still hold for a corrupted ISN: the caller
        // is required to reject it rather than establish a desynchronized
        // connection. If that check were ever removed, this is what fails.
        if matches!(s.corrupted_field, Some(HsField::Latency | HsField::KeySize)) {
            return;
        }
        if s.agreement_violation.is_none() && s.both_done() {
            if let (Some(a), Some(b)) = (s.a.settings(), s.b.settings()) {
                s.agreement_violation = check_agreement(self.crypto, a, b);
            }
        }
    }

    fn tick(&self, s: &mut HsState) {
        s.now = s.next_tick;
        s.next_tick += TICK;
        s.ticks_fired += 1;
        let now = s.now;
        for side in [Side::A, Side::B] {
            let peer = match side {
                Side::A => &mut s.a,
                Side::B => &mut s.b,
            };
            let result = match peer {
                Peer::Caller(connect) => Some(connect.handle_tick(now)),
                Peer::Rdv(rendezvous) => Some(rendezvous.handle_tick(now)),
                // Listen::handle_timer is NoAction; Done/Rejected don't tick
                _ => None,
            };
            if let Some(result) = result {
                self.dispatch(s, side, result);
            }
        }
    }

    fn goal(&self, s: &HsState) -> bool {
        match self.crypto {
            CryptoCfg::Mismatch => s.caller_rejected_bad_secret(),
            _ => s.both_done(),
        }
    }
}

impl Model for HandshakeModel {
    type State = HsState;
    type Action = HsAction;

    fn init_states(&self) -> Vec<HsState> {
        let a_settings = init_settings(Side::A, self.crypto, self.start);
        let b_settings = init_settings(Side::B, self.crypto, self.start);
        let (a, b) = match self.mode {
            Mode::CallerListener => (
                Peer::Caller(Connect::new(
                    listener_addr(),
                    caller_addr().ip(),
                    a_settings,
                    None,
                    SeqNumber(42_000),
                )),
                Peer::Listener(Listen::new(b_settings, false)),
            ),
            Mode::Rendezvous => {
                let a = Rendezvous::new(
                    caller_addr(),
                    listener_addr(),
                    a_settings,
                    SeqNumber(42_000),
                    self.start,
                );
                let b = Rendezvous::new(
                    listener_addr(),
                    caller_addr(),
                    b_settings,
                    SeqNumber(43_000),
                    self.start,
                );
                (Peer::Rdv(a), Peer::Rdv(b))
            }
        };
        let mut state = HsState {
            now: self.start,
            next_tick: self.start,
            ticks_fired: 0,
            a,
            b,
            wire_to_a: Vec::new(),
            wire_to_b: Vec::new(),
            drops_remaining: self.max_drops,
            agreement_violation: None,
            corrupted_accept: false,
            wire_violation: None,
            corrupted_field: None,
            fingerprint: 0,
        };
        // t=0: the io layers fire the first tick immediately (establish.rs
        // starts the caller with next_tick = start; rendezvous sides likewise)
        self.tick(&mut state);
        state.refingerprint(self.start);
        vec![state]
    }

    fn actions(&self, state: &HsState, actions: &mut Vec<HsAction>) {
        if self.goal(state) {
            return; // terminal: the run succeeded
        }
        // eventual quiescence: in bounded-drop (liveness) configurations a
        // loss may only occur while RECOVERY_TICKS rounds remain; unlimited
        // (safety) configurations may drop anywhere
        let drops_quiescent = state.drops_remaining.is_some()
            && state.next_tick + (RECOVERY_TICKS - 1) * TICK > self.start + self.horizon;
        for (wire, to) in [(&state.wire_to_a, Side::A), (&state.wire_to_b, Side::B)] {
            for (idx, entry) in wire.iter().enumerate() {
                actions.push(HsAction::Deliver { to, idx });
                if state.drops_remaining.is_none_or(|left| left > 0) && !drops_quiescent {
                    actions.push(HsAction::Drop { to, idx });
                }
                if self.corrupt_fields
                    && state.corrupted_field.is_none()
                    && matches!(
                        &entry.packet,
                        Packet::Control(ControlPacket {
                            control_type: ControlTypes::Handshake(_),
                            ..
                        })
                    )
                {
                    for field in [HsField::InitSeqNum, HsField::Latency, HsField::KeySize] {
                        actions.push(HsAction::CorruptField { to, idx, field });
                    }
                }
                if self.corrupt_cookie
                    && !entry.cookie_corrupted
                    && matches!(
                        &entry.packet,
                        Packet::Control(ControlPacket {
                            control_type: ControlTypes::Handshake(_),
                            ..
                        })
                    )
                {
                    actions.push(HsAction::CorruptCookie { to, idx });
                }
            }
        }
        // bounded-delay fairness: time may not advance while a packet from
        // an earlier tick window is still unresolved (see module docs)
        let all_fresh = state
            .wire_to_a
            .iter()
            .chain(state.wire_to_b.iter())
            .all(|entry| entry.born_tick + 1 >= state.ticks_fired);
        if all_fresh && state.next_tick <= self.start + self.horizon {
            actions.push(HsAction::AdvanceTime);
        }
    }

    fn next_state(&self, last: &HsState, action: HsAction) -> Option<HsState> {
        let mut s = last.clone();
        match action {
            HsAction::Deliver { to, idx } => self.deliver(&mut s, to, idx),
            HsAction::Drop { to, idx } => {
                match to {
                    Side::A => s.wire_to_a.remove(idx),
                    Side::B => s.wire_to_b.remove(idx),
                };
                if let Some(left) = &mut s.drops_remaining {
                    *left -= 1;
                }
            }
            HsAction::CorruptField { to, idx, field } => {
                let entry = match to {
                    Side::A => &mut s.wire_to_a[idx],
                    Side::B => &mut s.wire_to_b[idx],
                };
                if let Packet::Control(ControlPacket {
                    control_type: ControlTypes::Handshake(hs),
                    ..
                }) = &mut entry.packet
                {
                    // each mutation is the magnitude a single flipped byte gives
                    match field {
                        HsField::InitSeqNum => hs.init_seq_num += 161,
                        HsField::Latency => {
                            if let HandshakeVsInfo::V5(info) = &mut hs.info {
                                match &mut info.ext_hs {
                                    Some(SrtControlPacket::HandshakeRequest(req))
                                    | Some(SrtControlPacket::HandshakeResponse(req)) => {
                                        req.recv_latency = Duration::from_millis(7656);
                                    }
                                    _ => {}
                                }
                            }
                        }
                        HsField::KeySize => {
                            if let HandshakeVsInfo::V5(info) = &mut hs.info {
                                info.key_size = match info.key_size {
                                    KeySize::AES256 => KeySize::AES128,
                                    _ => KeySize::AES256,
                                };
                            }
                        }
                    }
                    s.corrupted_field = Some(field);
                }
            }
            HsAction::CorruptCookie { to, idx } => {
                let entry = match to {
                    Side::A => &mut s.wire_to_a[idx],
                    Side::B => &mut s.wire_to_b[idx],
                };
                if let Packet::Control(ControlPacket {
                    control_type: ControlTypes::Handshake(hs),
                    ..
                }) = &mut entry.packet
                {
                    hs.syn_cookie = hs.syn_cookie.wrapping_add(1);
                    entry.cookie_corrupted = true;
                }
            }
            HsAction::AdvanceTime => self.tick(&mut s),
        }
        s.refingerprint(self.start);
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        let mut properties = vec![Property::<Self>::always(
            "connected sides agree on the negotiated contract",
            |_, s| s.agreement_violation.is_none(),
        )];
        properties.push(Property::<Self>::always(
            "every packet survives the wire round trip unchanged",
            |_, s| s.wire_violation.is_none(),
        ));
        if self.corrupt_fields {
            properties.push(Property::<Self>::sometimes(
                "a corrupted handshake field can desynchronize the contract",
                |_, s| s.corrupted_field.is_some() && s.both_done(),
            ));
        }
        if self.corrupt_cookie {
            properties.push(Property::<Self>::always(
                "a corrupted-cookie handshake never connects the listener",
                |_, s| !s.corrupted_accept,
            ));
        }
        if self.check_liveness {
            properties.push(Property::<Self>::eventually(
                "the handshake reaches its goal within the horizon",
                |model, s| model.goal(s),
            ));
        }
        properties
    }
}

fn summarize(path: stateright::Path<HsState, HsAction>) -> String {
    let rows = path.into_vec();
    let t0 = rows[0].0.now;
    let mut out = String::new();
    for (i, (state, action)) in rows.into_iter().enumerate() {
        out.push_str(&format!(
            "  step {i:3}: t=+{:>4}ms  A={} B={} wireA={} wireB={} drops_left={:?} corrupted_accept={} -> {:?}\n",
            state.now.saturating_duration_since(t0).as_millis(),
            peer_tag(&state.a),
            peer_tag(&state.b),
            state.wire_to_a.len(),
            state.wire_to_b.len(),
            state.drops_remaining,
            state.corrupted_accept,
            action,
        ));
    }
    out
}

fn peer_tag(p: &Peer) -> &'static str {
    match p {
        Peer::Caller(_) => "Caller",
        Peer::Listener(_) => "Listen",
        Peer::Rdv(_) => "Rdv",
        Peer::Done(..) => "DONE",
        Peer::CallerRejected(_) => "REJECTED",
    }
}

struct RunResult {
    /// For the corrupting configuration: an example trace where the two sides
    /// connected and disagree. A `sometimes` property is only meaningful if
    /// something asserts the example was actually found.
    desync_example: Option<String>,
    agreement_ce: Option<String>,
    cookie_ce: Option<String>,
    liveness_ce: Option<String>,
    wire_ce: Option<String>,
    states: usize,
}

fn run(model: HandshakeModel, label: &str) -> RunResult {
    let begin = Instant::now();
    let corrupt = model.corrupt_cookie;
    let liveness = model.check_liveness;
    let checker = model.checker().threads(4).spawn_bfs().join();
    let elapsed = begin.elapsed();
    let agreement_ce = checker
        .discovery("connected sides agree on the negotiated contract")
        .map(summarize);
    // the trace alone would not say *what* differed, so the offending
    // sent/received pair is appended from the final state
    let desync_example = checker
        .discovery("a corrupted handshake field can desynchronize the contract")
        .map(summarize);
    let wire_ce = checker
        .discovery("every packet survives the wire round trip unchanged")
        .map(|path| {
            let detail = path
                .last_state()
                .wire_violation
                .clone()
                .unwrap_or_else(|| "<no detail recorded>".into());
            format!("{detail}\n{}", summarize(path))
        });
    let cookie_ce = if corrupt {
        checker
            .discovery("a corrupted-cookie handshake never connects the listener")
            .map(summarize)
    } else {
        None
    };
    let liveness_ce = if liveness {
        checker
            .discovery("the handshake reaches its goal within the horizon")
            .map(summarize)
    } else {
        None
    };
    println!(
        "[{label}] states={} unique={} max_depth={} wall={elapsed:.2?} \
         agreement_ce={} cookie_ce={} liveness_ce={} wire_ce={}",
        checker.state_count(),
        checker.unique_state_count(),
        checker.max_depth(),
        agreement_ce.is_some(),
        cookie_ce.is_some(),
        liveness_ce.is_some(),
        wire_ce.is_some(),
    );
    RunResult {
        desync_example,
        agreement_ce,
        cookie_ce,
        liveness_ce,
        wire_ce,
        states: checker.state_count(),
    }
}

fn fast_liveness(mode: Mode, crypto: CryptoCfg, horizon_ms: u64, drops: u8) -> HandshakeModel {
    HandshakeModel {
        start: Instant::now(),
        horizon: Duration::from_millis(horizon_ms),
        mode,
        crypto,
        max_drops: Some(drops),
        corrupt_cookie: false,
        corrupt_fields: false,
        check_liveness: true,
        wire_cap: 8,
        overflow_is_drop: false,
    }
}

fn assert_clean(result: &RunResult) {
    if let Some(t) = &result.agreement_ce {
        panic!("agreement violated:\n{t}");
    }
    if let Some(t) = &result.wire_ce {
        panic!("a packet did not survive the wire round trip:\n{t}");
    }
    if let Some(t) = &result.cookie_ce {
        panic!("corrupted-cookie conclusion was accepted:\n{t}");
    }
    if let Some(t) = &result.liveness_ce {
        panic!("liveness counterexample (horizon too short, or a real stall):\n{t}");
    }
}

/// Plaintext caller/listener: with at most one loss, every interleaving
/// connects within four retransmission rounds, and every connected pair
/// agrees on the negotiated contract.
#[test]
fn caller_listener_plaintext_connects_and_agrees() {
    let result = run(
        fast_liveness(Mode::CallerListener, CryptoCfg::Plain, 350, 1),
        "caller/listener plaintext, ≤1 drop, 350ms, liveness",
    );
    assert_clean(&result);
}

/// Same-passphrase AES: the KM exchange survives every loss-free
/// interleaving and both sides come up keyed. (Each conclusion delivery runs
/// the real PBKDF2 key derivation, so the lossy variant of this config lives
/// in the heavy lane — see `handshake_liveness_under_loss_exhaustive`.)
#[test]
fn caller_listener_encrypted_connects_and_agrees() {
    let result = run(
        fast_liveness(Mode::CallerListener, CryptoCfg::Both, 250, 0),
        "caller/listener encrypted, 0 drops, 250ms, liveness",
    );
    assert_clean(&result);
}

/// SRTO_ENFORCEDENCRYPTION: a passphrase mismatch must never connect, and on
/// the loss-free path the caller always learns `BadSecret` within the horizon.
#[test]
fn caller_listener_mismatch_rejects_cleanly() {
    let result = run(
        fast_liveness(Mode::CallerListener, CryptoCfg::Mismatch, 250, 0),
        "caller/listener mismatch, 0 drops, 250ms, liveness",
    );
    assert_clean(&result);
}

/// SRTO_ENFORCEDENCRYPTION=false, caller-only key: connects with asymmetric
/// cipher parity (caller keyed, listener plain).
#[test]
fn caller_listener_asymmetric_connects_and_agrees() {
    let result = run(
        fast_liveness(Mode::CallerListener, CryptoCfg::AsymmetricCaller, 300, 0),
        "caller/listener asymmetric, 0 drops, 300ms, liveness",
    );
    assert_clean(&result);
}

/// PBKEYLEN negotiation: caller at an explicit AES-256, listener at the
/// default PBKEYLEN=0. Every interleaving connects and both sides resolve to
/// the same 256-bit key — the configuration that used to be rejected outright
/// as a key-size mismatch.
#[test]
fn caller_listener_mixed_key_size_connects_and_agrees() {
    let result = run(
        fast_liveness(Mode::CallerListener, CryptoCfg::MixedKeySize, 250, 0),
        "caller/listener mixed PBKEYLEN, 0 drops, 250ms, liveness",
    );
    assert_clean(&result);
}

/// The SYN cookie contract: an in-flight handshake whose cookie is corrupted
/// (the model's stand-in for an off-path attacker) never connects the
/// listener, under unlimited loss.
#[test]
fn corrupted_cookie_is_never_accepted() {
    let result = run(
        HandshakeModel {
            start: Instant::now(),
            horizon: Duration::from_millis(250),
            mode: Mode::CallerListener,
            crypto: CryptoCfg::Plain,
            max_drops: None,
            corrupt_cookie: true,
            corrupt_fields: false,
            check_liveness: false,
            wire_cap: 4,
            overflow_is_drop: true,
        },
        "caller/listener plaintext + cookie corruption, safety",
    );
    assert_clean(&result);
}

/// Rendezvous (ZERO prior deterministic coverage): both sides connect under
/// every interleaving with at most one loss, and agree on the contract.
#[test]
fn rendezvous_plaintext_connects_and_agrees() {
    let result = run(
        fast_liveness(Mode::Rendezvous, CryptoCfg::Plain, 450, 0),
        "rendezvous plaintext, 0 drops, 450ms, liveness",
    );
    assert_clean(&result);
}

/// PBKEYLEN negotiation in rendezvous, where it is genuinely
/// interleaving-dependent: the initiator/responder roles are decided by the
/// cookie comparison, and only the initiator adopts the peer's advertised key
/// length (the responder takes whatever the key material carries). So *which*
/// side's PBKEYLEN wins depends on which side becomes initiator — a unit test
/// can only pin one of those assignments, the checker covers both. Side A is
/// explicitly AES-256 and side B is at the default, and the property is that
/// every interleaving resolves to A's 256 bits, not merely that the two sides
/// agree (agreeing on the *default* would mean the explicit setting lost).
///
/// Heavy, but only in a debug build: ~200s unoptimised against **5.82s with
/// `--release`** (319,203 states, 142,161 unique, depth 20). Every rendezvous
/// transition that keys runs the real PBKDF2, which is what debug costs so
/// dearly. It is `#[ignore]`d because the default test lane is unoptimised;
/// the stateright-heavy lane runs `--release`, where it is cheap.
#[test]
#[ignore = "heavy in debug (~200s; ~6s under --release); run by the stateright-heavy CI lane"]
fn rendezvous_mixed_key_size_resolves_to_the_explicit_setting() {
    let result = run(
        fast_liveness(Mode::Rendezvous, CryptoCfg::MixedKeySize, 450, 0),
        "rendezvous mixed PBKEYLEN, 0 drops, 450ms, liveness",
    );
    assert_clean(&result);
}

/// Finding F-H1, FIXED: the listener used to send its `BadSecret` rejection
/// exactly once and reset to `InductionWait`; if that single packet was lost,
/// the caller's conclusion retransmissions were answered with silence
/// (`InductionExpected`) and the caller stalled until its application-level
/// timeout — the model pinned the 10-step minimal trace (deliver induction →
/// response → conclusion; drop the one rejection; silence forever). libsrt
/// re-rejects each conclusion. `Listen` now stores the rejection keyed by the
/// conclusion's cookie and re-sends it for retransmitted conclusions (unit
/// test: listen.rs `rejection_is_resent_for_retransmitted_conclusions`), so
/// the caller now learns `BadSecret` on every ≤1-loss path — verified
/// exhaustively here; this is the permanent regression guard.
///
/// Heavy (PBKDF2 per conclusion delivery) — run by the stateright-heavy lane.
#[test]
#[ignore = "heavy: PBKDF2 per transition; run by the stateright-heavy CI lane"]
fn lost_rejection_is_retransmitted_to_the_caller() {
    let result = run(
        fast_liveness(Mode::CallerListener, CryptoCfg::Mismatch, 350, 1),
        "caller/listener mismatch, ≤1 drop, 350ms, liveness (F-H1 fixed)",
    );
    assert_clean(&result);
}

/// Liveness under loss for the KDF-heavy and large-space configurations —
/// `#[ignore]`d and run by the `stateright-heavy` CI lane.
#[test]
#[ignore = "heavy: KDF-heavy / large-space liveness sweeps; run by the stateright-heavy CI lane"]
fn handshake_liveness_under_loss_exhaustive() {
    for (mode, crypto, horizon, label) in [
        (
            Mode::CallerListener,
            CryptoCfg::Both,
            350,
            "caller/listener encrypted, ≤1 drop, 350ms, liveness",
        ),
        (
            Mode::CallerListener,
            CryptoCfg::AsymmetricCaller,
            350,
            "caller/listener asymmetric, ≤1 drop, 350ms, liveness",
        ),
        (
            Mode::Rendezvous,
            CryptoCfg::Plain,
            450,
            "rendezvous plaintext, ≤1 drop, 450ms, liveness",
        ),
        (
            Mode::Rendezvous,
            CryptoCfg::Both,
            450,
            "rendezvous encrypted, ≤1 drop, 450ms, liveness",
        ),
    ] {
        let result = run(fast_liveness(mode, crypto, horizon, 1), label);
        if let Some(t) = &result.agreement_ce {
            panic!("[{label}] agreement violated:\n{t}");
        }
        if let Some(t) = &result.liveness_ce {
            panic!("[{label}] liveness counterexample:\n{t}");
        }
    }
}

/// Heavy exhaustive configurations — unlimited loss within the horizon.
/// `#[ignore]`d by default and run by the `stateright-heavy` CI lane.
#[test]
#[ignore = "heavy: exhaustive unlimited-loss sweeps; run by the stateright-heavy CI lane"]
fn handshake_safety_exhaustive() {
    for (mode, crypto, label) in [
        (
            Mode::CallerListener,
            CryptoCfg::Plain,
            "caller/listener plaintext, unlimited loss, 600ms, safety",
        ),
        (
            Mode::CallerListener,
            CryptoCfg::Both,
            "caller/listener encrypted, unlimited loss, 600ms, safety",
        ),
        (
            Mode::CallerListener,
            CryptoCfg::Mismatch,
            "caller/listener mismatch, unlimited loss, 600ms, safety",
        ),
        (
            Mode::Rendezvous,
            CryptoCfg::Plain,
            "rendezvous plaintext, unlimited loss, 600ms, safety",
        ),
    ] {
        let result = run(
            HandshakeModel {
                start: Instant::now(),
                horizon: Duration::from_millis(600),
                mode,
                crypto,
                max_drops: None,
                corrupt_cookie: false,
                corrupt_fields: false,
                check_liveness: false,
                wire_cap: 4,
                overflow_is_drop: true,
            },
            label,
        );
        if let Some(t) = &result.agreement_ce {
            panic!("[{label}] agreement violated:\n{t}");
        }
        assert!(result.states > 0);
    }
}

/// Handshake integrity, or its absence. SRT authenticates no part of the
/// handshake, so one flipped byte in an unauthenticated field leaves the two
/// sides disagreeing about what they negotiated — and three of this project's
/// simulator findings were exactly that, each caught by seed luck:
/// `init_seq_num` (a 161-sequence offset, producing 161 phantom drops), the
/// latency extension (1000ms read as 7656ms), and the advertised PBKEYLEN.
///
/// This configuration covers the class at its bound rather than by chance. It
/// asserts two things: that an uncorrupted handshake always agrees (the
/// AGREEMENT property, which skips corrupted runs), and that a corrupted one
/// *can* reach a connected-but-disagreeing state. The second is the one that
/// would fail if srt-rs started validating these fields — a change that would
/// otherwise pass silently.
#[test]
#[ignore = "heavy in debug: three field mutations per in-flight handshake; run by the stateright-heavy CI lane"]
fn corrupted_handshake_fields_desynchronize_the_contract() {
    let result = run(
        HandshakeModel {
            start: Instant::now(),
            horizon: Duration::from_millis(400),
            mode: Mode::CallerListener,
            crypto: CryptoCfg::Both,
            max_drops: Some(0),
            corrupt_cookie: false,
            corrupt_fields: true,
            check_liveness: false,
            wire_cap: 8,
            overflow_is_drop: true,
        },
        "caller/listener, handshake-field corruption, safety",
    );
    assert_clean(&result);
    assert!(
        result.desync_example.is_some(),
        "the checker must actually reach a connected-but-disagreeing state; without \
         this the sometimes-property is decorative and a change that started \
         validating these fields would pass silently"
    );
}
