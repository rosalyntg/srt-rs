# Changelog

All notable changes to this project are documented here. Versions apply to the
whole workspace: `srt-protocol`, `srt-tokio`, `srt-c`, and `srt-transmit` are
released together.

## [Unreleased]

### Security

- **A listener no longer keeps state for every address it receives from.** Every
  packet that parsed added a session, and nothing removed the session of a
  handshake that stopped halfway. A listener's memory grew with the number of
  addresses that had sent it a packet. Only an induction adds a session now. The
  listener removes a session whose conclusion does not arrive within 10 seconds.

### Fixed

- **An unfinished handshake no longer blocks later callers from its address.**
  The listener answered their induction with the response to the first caller.
  That response carries the first caller's socket id, so they ignored it and
  timed out. An induction with a different socket id now starts a new handshake.

- **`ConnectionRequest::accept` no longer waits forever for a caller that sent
  no usable SRT extension.** The listener ignored the application's answer, and
  the address stayed blocked. The listener now rejects such a caller with
  `SRT_REJ_ROGUE` before it asks the application.

- **A listener now removes closed connections on its timer.** It kept a closed
  connection until another packet arrived from its address, which may never
  happen. A long-running listener therefore grew with every connection it had
  served. `ListenerStatistics::cx_dropped` now counts every closed connection
  when the listener removes it.

## [0.5.1]

### Security

- **Dependencies updated for seven advisories**, one of them high severity:
  `mio` (CVE-2024-27308), `bytes` (CVE-2026-25541), `h2`
  (GHSA-q6cp-qfwq-4gcv), `idna` (CVE-2024-12224), `tokio`
  (GHSA-rr8g-9fpq-6wmg), `tracing-subscriber` (CVE-2025-58160), and `rand`
  (GHSA-cq8v-f236-94qc). All were reachable only through the lockfile, so the
  published crates' version requirements already admitted the patched
  releases; a consumer resolving its own tree was never pinned to a vulnerable
  version by srt-rs.

- **The caller now verifies the initial sequence number the responder echoes.**
  SRT's handshake carries no integrity check, so a conclusion response
  corrupted or spoofed in flight could change the agreed initial sequence
  number and desynchronize the two sides' sequence spaces. In simulation a
  3,801,088-sequence offset left the receiver's buffer that far ahead of the
  sender's data: every packet arrived "too late", nothing was ever
  acknowledged, and a connection that looked established delivered nothing at
  all. libsrt has always checked this and calls it a security check
  (`core.cpp`, `MJ_SETUP`/`MN_SECURITY`); srt-rs carried a TODO for it.
  Rendezvous is exempt, as it is in the reference, since both sides choose.

### Fixed

- **A missing packet at the receive buffer front scheduled no wakeup**, so the
  too-late drop that would clear it was never called. A lost slot carries no
  timestamp, so it has no release time of its own and the scheduler was given
  nothing to wake for. Arriving packets mask this, because each one drives a
  release attempt and the gap clears on one of them; the stall only becomes
  permanent once the stream goes quiet, and then every packet behind the gap is
  stranded for good. Nothing retransmits a packet the sender abandoned to its
  own too-late drop, and the draft sends no DropRequest for one — "the receiver
  is expected to drop it anyway" (draft §3.2.9) — so the receiver is the only
  party that can resolve it. The deadline is now the play time of the earliest
  later present packet plus the tolerance window, matching the drop path's own
  threshold.

- **A NAK for already-acknowledged data was answered with a DropRequest**,
  telling the receiver to abandon packets that had arrived. Sequences behind
  the send buffer's front were all treated as "stale", conflating data that was
  acknowledged with data that left the buffer unacknowledged; with TLPKTDROP
  negotiated, the former was announced as dropped. libsrt cannot do this — its
  loss list is bounded below by the last ACK and drop requests come only from
  its too-late machinery. In simulation this stalled a stream for 1434
  consecutive sends.

### Changed

- **The default send buffer is no longer 264x smaller than the receive buffer.**
  `Sender::buffer_size` defaulted to 46592 bytes — which is the *minimum legal
  receive buffer*, not a send-buffer size — giving ~32 packets at a 1500-byte
  segment, while the receiver defaulted to 8192x1500. libsrt defaults both
  directions to `DEF_BUFFER_SIZE = 8192` packets (`socketconfig.h`), and srt-rs
  now matches. With any latency worth configuring, 32 packets in flight meant
  the sender's own too-late-packet-drop shed most of a stream: a simulation run
  measured 1605 of 2000 packets abandoned by the sender. Applications that
  relied on the small default will now see a larger send buffer (12 MB,
  the same as the receive buffer); set `SRTO_SNDBUF` to restore a smaller one.

## [0.5.0]

A hardening release. Everything wire-visible in it was verified against libsrt
1.5.7, and the protocol is now exercised by a deterministic simulation harness
with an executable spec, bounded proofs, and exhaustive model checking of the
control plane.

Why a minor bump rather than a patch: several defaults and behaviors changed in
ways an application can observe, even though no public API was removed.

### Security

- **AES-GCM authentication bypass.** An unencrypted data packet arriving on a
  GCM session was accepted without authentication. It is now rejected.
- **Denial of service via NAK.** A single 16-byte, parse-valid NAK could make
  loss handling walk roughly 10⁹ sequence numbers — 68.8 seconds of CPU per
  packet, measured. Hostile ranges are clipped to the live send window (0.01s).
- **Remotely reachable panics removed.** A corrupted key-flags byte panicked
  during AES key unwrap; a wrap-crossing `DropRequest` panicked while indexing
  the receive buffer; retransmission-timeout arithmetic overflowed on hostile
  wire RTT. These now reject or saturate.
- **Key material validation.** Mid-session salt or cipher changes are rejected
  (the salt's nonce base is covered by no integrity check), empty key-flag
  messages are rejected, and key retirement is paced so that a deep
  retransmission tail can never outlive the key it was encrypted with.

### Fixed

- `SeqNumber::saturating_sub` did raw subtraction instead of modular, so
  wrap-crossing drop requests mis-indexed the receive buffer.
- `Sub<TimeSpan> for Instant` added instead of subtracting.
- `TimeBase` never re-anchored on a link with sustained jitter, degrading TSBPD
  after roughly 36 minutes of uptime.
- `TimeSpan::MIN / -1` overflowed; all `TimeSpan` arithmetic now saturates.
- `From<Duration> for TimeSpan` panicked above 35.8 minutes.
- A queued Shutdown could be discarded by the receive-drain close, and again by
  a simultaneous bidirectional close.
- A lost rejection left the caller retransmitting into silence until its connect
  timeout; retransmitted conclusions are now re-rejected.
- `too_late_packet_drop = false` was a permanent stall; it is now quasi-reliable.
- Receive statistics double-counted drops, counted ranges where they should
  count packets, and inverted `rx_ack2_errors`.

### Added

- **AES-GCM** (`SRTO_CRYPTOMODE`), interop-verified against libsrt.
- **`SRTO_ENFORCEDENCRYPTION`** and capability-flag negotiation.
- **`SRTO_RETRANSMITALGO`**: the efficient algorithm is now implemented rather
  than parsed and ignored.
- **`SRTO_SNDDROPDELAY`**: honored rather than ignored.
- **`SRTO_PBKEYLEN` negotiation.** `0` means "do not advertise, adopt the peer's
  key length" — it is no longer a local alias for 16. An AES-256 caller reaching
  a listener left at the default used to be rejected outright.
- **Statistics**: headline gauges populated and `srt_bstats` implemented in
  `srt-c`; receive counters now classify novelty the way libsrt does.
- `SRTO_PBKEYLEN` getter and setter in `srt-c`.

### Changed

- `kmpreannounce` now defaults to 2¹⁵ packets (≥ the default flow control
  window), so a retired key outlives every in-flight retransmission.
- `peer_idle_timeout` below roughly 4.8 seconds was silently ineffective; the
  floor is now explicit.
- Connection setup takes an injected RNG, cookie secret, and clock anchor, so an
  entire session replays deterministically from a seed.
- SYN cookies are keyed with SipHash-1-3 rather than a prefixed `DefaultHasher`.

### Verification

- A deterministic simulation harness with loss, delay, duplication, corruption,
  and correlated-burst fault models, checked against an **envelope oracle** —
  the allowed-behavior specification written as rustdoc directly on the
  assertions that enforce it, across six clause families. Every *behavioural*
  deviation in its known-deviations table is fixed; three documented entries
  remain, all of them inert features or tolerance notes (D6 wakeup
  granularity after a loss, D17 `in_order_delivery`/`SRTO_LOSSMAXTTL` wired
  but unused, D20 ten always-zero statistics fields).
- **Kani**: 10 bounded-proof harnesses over the arithmetic kernel (circular
  ordering lawfulness, saturating time and sequence arithmetic, NAK window
  clipping), run in CI.
- **stateright**: exhaustive model checking of the real caller, listener,
  rendezvous, and close state machines — the production types are the model —
  including the first deterministic rendezvous coverage in the project.
- **Fuzzing** in CI, plus property tests and libsrt interop tests for every
  wire-visible change.
