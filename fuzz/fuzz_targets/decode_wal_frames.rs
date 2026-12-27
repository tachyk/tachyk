#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = tachyk_wal::format::verify_wal_header(data);
    let _ = tachyk_wal::format::decode_wal_frames(data);
    let _ = tachyk_wal::format::decode_snapshot(data);
});
