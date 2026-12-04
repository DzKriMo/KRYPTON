#![no_main]

use krypton_http_model::{find_head_end, redact_headers};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (out, count) = redact_headers(data, &["cookie", "authorization"]);
    if count == 0 {
        assert_eq!(out, data);
    }
    // The body after the head is never touched.
    if let Some(end) = find_head_end(data) {
        assert!(out.ends_with(&data[end..]));
    }
});
