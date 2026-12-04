#![no_main]

use krypton_http_model::parse_chunk_size;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(size) = parse_chunk_size(data) {
        // Whatever parsed must have come from hex digits that print back
        // to the same number.
        let printed = format!("{size:x}\r\n");
        assert_eq!(parse_chunk_size(printed.as_bytes()), Ok(size));
    }
});
