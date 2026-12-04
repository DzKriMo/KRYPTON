//! Property tests: the parsers must never panic, and the pieces that
//! round-trip must round-trip, whatever bytes arrive.

use krypton_http_model::{
    Framing, find_head_end, parse_chunk_size, parse_request_head, parse_response_head,
    redact_headers,
};
use proptest::collection::vec;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]

    #[test]
    fn request_heads_never_panic(bytes in vec(any::<u8>(), 0..2048)) {
        if let Ok(Some(head)) = parse_request_head(&bytes) {
            let _ = head.framing();
            let _ = head.keeps_alive();
            prop_assert!(head.len <= bytes.len());
        }
    }

    #[test]
    fn text_like_request_heads_never_panic(
        method in "[A-Z]{1,8}",
        target in "[ -~]{0,40}",
        headers in vec(("[ -~]{0,16}", "[ -~]{0,32}"), 0..12),
    ) {
        let mut raw = format!("{method} {target} HTTP/1.1\r\n");
        for (name, value) in &headers {
            raw.push_str(&format!("{name}: {value}\r\n"));
        }
        raw.push_str("\r\n");
        if let Ok(Some(head)) = parse_request_head(raw.as_bytes()) {
            let _ = head.framing();
        }
    }

    #[test]
    fn response_heads_never_panic(bytes in vec(any::<u8>(), 0..2048), method in "[A-Z]{1,7}") {
        if let Ok(Some(head)) = parse_response_head(&bytes) {
            let _ = head.framing(&method);
            prop_assert!(head.len <= bytes.len());
        }
    }

    #[test]
    fn head_end_is_a_blank_line(bytes in vec(prop_oneof![Just(b'\r'), Just(b'\n'), any::<u8>()], 0..512)) {
        if let Some(end) = find_head_end(&bytes) {
            prop_assert!(end <= bytes.len());
            let head = &bytes[..end];
            prop_assert!(head.ends_with(b"\n\n") || head.ends_with(b"\n\r\n"));
        }
    }

    #[test]
    fn chunk_sizes_round_trip(n in any::<u64>(), upper in any::<bool>(), ext in proptest::option::of("[a-z]{1,8}(=[a-z0-9]{1,8})?")) {
        let mut line = if upper { format!("{n:X}") } else { format!("{n:x}") };
        if let Some(ext) = ext {
            line.push(';');
            line.push_str(&ext);
        }
        line.push_str("\r\n");
        prop_assert_eq!(parse_chunk_size(line.as_bytes()), Ok(n));
    }

    #[test]
    fn chunk_size_parser_never_panics(bytes in vec(any::<u8>(), 0..64)) {
        let _ = parse_chunk_size(&bytes);
    }

    #[test]
    fn content_length_is_read_exactly(n in any::<u64>()) {
        let raw = format!("POST / HTTP/1.1\r\nContent-Length: {n}\r\n\r\n");
        let head = parse_request_head(raw.as_bytes()).expect("valid").expect("complete");
        let expected = if n == 0 { Framing::None } else { Framing::Length(n) };
        prop_assert_eq!(head.framing(), Ok(expected));
    }

    #[test]
    fn redaction_only_changes_named_header_values(
        headers in vec(("[A-Za-z][A-Za-z-]{0,11}", "[ -~]{0,24}"), 1..8),
        body in vec(any::<u8>(), 0..64),
    ) {
        let mut message = b"GET / HTTP/1.1\r\n".to_vec();
        for (name, value) in &headers {
            message.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        message.extend_from_slice(b"\r\n");
        message.extend_from_slice(&body);

        // Redact whatever the first header is called.
        let target = headers[0].0.clone();
        let expected = headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case(&target)).count();
        let (out, count) = redact_headers(&message, &[&target]);
        prop_assert_eq!(count, expected);
        prop_assert!(out.ends_with(&body));

        let out_lines = out.split(|&b| b == b'\n').count();
        let in_lines = message.split(|&b| b == b'\n').count();
        prop_assert_eq!(out_lines, in_lines);

        // Nothing to redact means nothing changes.
        let (same, none) = redact_headers(&message, &["x-not-present-anywhere"]);
        prop_assert_eq!(none, 0);
        prop_assert_eq!(same, message);
    }
}
