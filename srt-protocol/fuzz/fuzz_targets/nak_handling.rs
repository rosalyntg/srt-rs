#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use srt_protocol::packet::{ControlTypes, Packet};

// Any NAK that survives parsing must decompress without panicking and
// without unbounded iteration (ranges are validated at parse time).
fuzz_target!(|data: &[u8]| {
    let mut buf = Cursor::new(data);
    if let Ok(Packet::Control(control)) = Packet::parse(&mut buf, false) {
        if let ControlTypes::Nak(nak) = control.control_type {
            let _ = nak.iter_decompressed().take(1 << 20).count();
        }
    }
});
