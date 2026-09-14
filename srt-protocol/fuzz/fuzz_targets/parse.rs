#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use srt_protocol::packet::Packet;

// Packet::parse is reachable by any remote peer before authentication:
// it must never panic, and anything it accepts must survive a
// serialize/reparse round trip unchanged.
fuzz_target!(|data: &[u8]| {
    for ipv6 in [false, true] {
        let mut buf = Cursor::new(data);
        if let Ok(packet) = Packet::parse(&mut buf, ipv6) {
            let mut out = Vec::new();
            packet.serialize(&mut out);
            let reparsed = Packet::parse(&mut Cursor::new(&out[..]), ipv6)
                .expect("serialized packet must reparse");
            assert_eq!(packet, reparsed, "parse-serialize-parse must be identity");
        }
    }
});
