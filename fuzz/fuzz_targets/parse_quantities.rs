#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = tachyk_compat::parse_cpu_millis(s);
        let _ = tachyk_compat::parse_mem_mib(s);
    }
});
