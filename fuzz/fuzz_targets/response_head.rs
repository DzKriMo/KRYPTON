#![no_main]

use krypton_http_model::parse_response_head;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(Some(head)) = parse_response_head(data) {
        assert!(head.len <= data.len());
        let _ = head.framing("GET");
        let _ = head.framing("HEAD");
        let _ = head.keeps_alive();
    }
});
