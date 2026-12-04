//! Chained encode and decode steps for the Decoder (ADR 0010). Every step
//! says when it failed, and when it succeeded only by guessing or by
//! dropping something, so a result is never silently different from what
//! a server would see.

use std::io::{Read, Write};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use flate2::Compression;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use flate2::write::{GzEncoder, ZlibEncoder};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::jwt::decode_base64url;
use crate::urlenc::{decode_percent, encode_all};

/// Largest output a decompression step may produce.
pub const MAX_OUTPUT: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transform {
    Url,
    Base64,
    #[serde(rename = "base64url")]
    Base64Url,
    Hex,
    Html,
    /// Backslash escapes: `é`, `\x41`, `\n`.
    Unicode,
    Gzip,
    /// zlib-wrapped deflate, as HTTP uses it; raw deflate is read too.
    Deflate,
    /// Token to `{header, claims, signature}` JSON and back.
    Jwt,
}

impl Transform {
    pub const ALL: [Transform; 9] = [
        Transform::Url,
        Transform::Base64,
        Transform::Base64Url,
        Transform::Hex,
        Transform::Html,
        Transform::Unicode,
        Transform::Gzip,
        Transform::Deflate,
        Transform::Jwt,
    ];

    pub fn name(&self) -> &'static str {
        match self {
            Transform::Url => "url",
            Transform::Base64 => "base64",
            Transform::Base64Url => "base64url",
            Transform::Hex => "hex",
            Transform::Html => "html",
            Transform::Unicode => "unicode",
            Transform::Gzip => "gzip",
            Transform::Deflate => "deflate",
            Transform::Jwt => "jwt",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Encode,
    Decode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    pub transform: Transform,
    pub direction: Direction,
}

impl std::str::FromStr for Step {
    type Err = String;

    /// Parses `base64-decode`, `url-encode` and so on.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (name, direction) = s
            .rsplit_once('-')
            .ok_or_else(|| format!("`{s}` should look like base64-decode or url-encode"))?;
        let direction = match direction {
            "encode" => Direction::Encode,
            "decode" => Direction::Decode,
            other => return Err(format!("`{other}` is not encode or decode")),
        };
        let transform = Transform::ALL
            .into_iter()
            .find(|t| t.name() == name)
            .ok_or_else(|| {
                let names: Vec<_> = Transform::ALL.iter().map(Transform::name).collect();
                format!("unknown transform `{name}`; known: {}", names.join(", "))
            })?;
        Ok(Step {
            transform,
            direction,
        })
    }
}

/// What one step produced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StepResult {
    pub output: Vec<u8>,
    /// The step worked but guessed, dropped or kept something as written.
    pub warnings: Vec<String>,
    /// The step failed; the chain stops here.
    pub error: Option<String>,
}

/// Runs `steps` over `input` in order, stopping at the first failure.
pub fn run(input: &[u8], steps: &[Step]) -> Vec<StepResult> {
    let mut results = Vec::with_capacity(steps.len());
    let mut current = input.to_vec();
    for step in steps {
        let mut warnings = Vec::new();
        let outcome = apply(&current, *step, &mut warnings);
        match outcome {
            Ok(output) => {
                current = output.clone();
                results.push(StepResult {
                    output,
                    warnings,
                    error: None,
                });
            }
            Err(error) => {
                results.push(StepResult {
                    output: Vec::new(),
                    warnings,
                    error: Some(error),
                });
                break;
            }
        }
    }
    results
}

/// Applies one step.
pub fn apply(input: &[u8], step: Step, warnings: &mut Vec<String>) -> Result<Vec<u8>, String> {
    use Direction::{Decode, Encode};
    match (step.transform, step.direction) {
        (Transform::Url, Encode) => Ok(encode_all(input).into_bytes()),
        (Transform::Url, Decode) => {
            let text = as_text(input, warnings);
            if has_malformed_escape(&text) {
                warnings.push("malformed % escapes were kept as written".into());
            }
            if text.contains('+') {
                warnings.push(
                    "`+` was kept; it means a space only in query strings and form bodies".into(),
                );
            }
            Ok(decode_percent(&text))
        }
        (Transform::Base64, Encode) => Ok(STANDARD.encode(input).into_bytes()),
        (Transform::Base64, Decode) => base64_decode(input, false, warnings),
        (Transform::Base64Url, Encode) => Ok(URL_SAFE_NO_PAD.encode(input).into_bytes()),
        (Transform::Base64Url, Decode) => base64_decode(input, true, warnings),
        (Transform::Hex, Encode) => Ok(input
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
            .into_bytes()),
        (Transform::Hex, Decode) => hex_decode(input, warnings),
        (Transform::Html, Encode) => Ok(html_encode(&as_text(input, warnings)).into_bytes()),
        (Transform::Html, Decode) => {
            Ok(html_decode(&as_text(input, warnings), warnings).into_bytes())
        }
        (Transform::Unicode, Encode) => Ok(escape(&as_text(input, warnings)).into_bytes()),
        (Transform::Unicode, Decode) => {
            Ok(unescape(&as_text(input, warnings), warnings).into_bytes())
        }
        (Transform::Gzip, Encode) => {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(input).map_err(|e| e.to_string())?;
            encoder.finish().map_err(|e| e.to_string())
        }
        (Transform::Gzip, Decode) => inflate(GzDecoder::new(input), "gzip"),
        (Transform::Deflate, Encode) => {
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(input).map_err(|e| e.to_string())?;
            encoder.finish().map_err(|e| e.to_string())
        }
        (Transform::Deflate, Decode) => inflate(ZlibDecoder::new(input), "deflate").or_else(|_| {
            let raw = inflate(DeflateDecoder::new(input), "deflate")?;
            warnings.push("raw deflate without the zlib header".into());
            Ok(raw)
        }),
        (Transform::Jwt, Decode) => jwt_decode(&as_text(input, warnings)),
        (Transform::Jwt, Encode) => jwt_encode(&as_text(input, warnings), warnings),
    }
}

/// Text steps need UTF-8. Anything else is replaced and reported.
fn as_text(input: &[u8], warnings: &mut Vec<String>) -> String {
    match std::str::from_utf8(input) {
        Ok(text) => text.to_string(),
        Err(_) => {
            warnings.push("the input is not valid UTF-8; invalid bytes were replaced".into());
            String::from_utf8_lossy(input).into_owned()
        }
    }
}

fn has_malformed_escape(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.iter().enumerate().any(|(i, &b)| {
        b == b'%'
            && !(i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit())
    })
}

fn base64_decode(input: &[u8], url: bool, warnings: &mut Vec<String>) -> Result<Vec<u8>, String> {
    let text: Vec<u8> = input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if text.len() != input.len() {
        warnings.push("whitespace was ignored".into());
    }
    let (padded, unpadded) = if url {
        (&URL_SAFE, &URL_SAFE_NO_PAD)
    } else {
        (&STANDARD, &STANDARD_NO_PAD)
    };
    if let Ok(out) = padded.decode(&text) {
        return Ok(out);
    }
    if let Ok(out) = unpadded.decode(&text) {
        // base64url is normally written without padding.
        if !url && text.len() % 4 != 0 {
            warnings.push("padding was missing".into());
        }
        return Ok(out);
    }
    let hint = if !url && text.iter().any(|b| matches!(b, b'-' | b'_')) {
        "; it contains - or _, so try base64url"
    } else if url && text.iter().any(|b| matches!(b, b'+' | b'/')) {
        "; it contains + or /, so try base64"
    } else {
        ""
    };
    Err(format!(
        "not valid {}{hint}",
        if url { "base64url" } else { "base64" }
    ))
}

fn hex_decode(input: &[u8], warnings: &mut Vec<String>) -> Result<Vec<u8>, String> {
    let text = String::from_utf8_lossy(input);
    let mut cleaned: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, ':' | '-'))
        .collect();
    if cleaned.len() != text.len() {
        warnings.push("spaces and separators were ignored".into());
    }
    if let Some(rest) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        cleaned = rest.to_string();
    }
    if cleaned.len() % 2 != 0 {
        return Err(format!("odd number of hex digits ({})", cleaned.len()));
    }
    cleaned
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let digits = std::str::from_utf8(pair).unwrap_or("zz");
            u8::from_str_radix(digits, 16).map_err(|_| format!("`{digits}` is not a hex byte"))
        })
        .collect()
}

fn inflate(mut reader: impl Read, name: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    reader
        .by_ref()
        .take(MAX_OUTPUT as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("not valid {name}: {e}"))?;
    if out.len() > MAX_OUTPUT {
        return Err(format!(
            "the decompressed data is larger than {} MiB",
            MAX_OUTPUT / 1024 / 1024
        ));
    }
    Ok(out)
}

fn html_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn named_entity(name: &str) -> Option<char> {
    Some(match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => '\u{a0}',
        "copy" => '\u{a9}',
        "reg" => '\u{ae}',
        "euro" => '\u{20ac}',
        _ => return None,
    })
}

fn html_decode(text: &str, warnings: &mut Vec<String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut unknown = false;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let end = after.find(';').filter(|&e| e > 0 && e <= 32);
        let decoded = end.and_then(|e| {
            let entity = &after[..e];
            let c = if let Some(num) = entity.strip_prefix('#') {
                let code = match num.strip_prefix(['x', 'X']) {
                    Some(hex) => u32::from_str_radix(hex, 16).ok(),
                    None => num.parse().ok(),
                };
                code.and_then(char::from_u32)
            } else {
                named_entity(entity)
            };
            c.map(|c| (c, e))
        });
        match decoded {
            Some((c, e)) => {
                out.push(c);
                rest = &after[e + 1..];
            }
            None => {
                unknown |= end.is_some();
                out.push('&');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    if unknown {
        warnings.push("unknown or invalid entities were kept as written".into());
    }
    out
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii() && !c.is_ascii_control() => out.push(c),
            c => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out
}

fn unescape(text: &str, warnings: &mut Vec<String>) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut kept = false;
    let mut i = 0;
    let hex_at = |from: usize, len: usize| -> Option<u32> {
        let digits: String = chars.get(from..from + len)?.iter().collect();
        if digits.chars().all(|c| c.is_ascii_hexdigit()) {
            u32::from_str_radix(&digits, 16).ok()
        } else {
            None
        }
    };
    while i < chars.len() {
        if chars[i] != '\\' || i + 1 == chars.len() {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let simple = match chars[i + 1] {
            'n' => Some('\n'),
            'r' => Some('\r'),
            't' => Some('\t'),
            '0' => Some('\0'),
            '\\' => Some('\\'),
            '"' => Some('"'),
            '\'' => Some('\''),
            '/' => Some('/'),
            _ => None,
        };
        if let Some(c) = simple {
            out.push(c);
            i += 2;
            continue;
        }
        let decoded = match chars[i + 1] {
            'x' => hex_at(i + 2, 2).and_then(char::from_u32).map(|c| (c, 4)),
            'u' if chars.get(i + 2) == Some(&'{') => {
                let close = chars[i + 3..].iter().position(|&c| c == '}');
                close.and_then(|len| {
                    hex_at(i + 3, len)
                        .and_then(char::from_u32)
                        .map(|c| (c, len + 4))
                })
            }
            'u' => hex_at(i + 2, 4).and_then(|unit| {
                if (0xd800..0xdc00).contains(&unit)
                    && chars.get(i + 6) == Some(&'\\')
                    && chars.get(i + 7) == Some(&'u')
                {
                    let low = hex_at(i + 8, 4)?;
                    let c = char::decode_utf16([unit as u16, low as u16]).next()?.ok()?;
                    Some((c, 12))
                } else {
                    char::from_u32(unit).map(|c| (c, 6))
                }
            }),
            _ => None,
        };
        match decoded {
            Some((c, len)) => {
                out.push(c);
                i += len;
            }
            None => {
                kept = true;
                out.push('\\');
                i += 1;
            }
        }
    }
    if kept {
        warnings.push("unknown or invalid escapes were kept as written".into());
    }
    out
}

fn jwt_decode(text: &str) -> Result<Vec<u8>, String> {
    let token = text.trim();
    let mut parts = token.split('.');
    let (Some(header), Some(claims), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("a JWT has three parts separated by dots".into());
    };
    let part = |segment: &str, what: &str| -> Result<Value, String> {
        let bytes =
            decode_base64url(segment).ok_or_else(|| format!("the {what} is not base64url"))?;
        serde_json::from_slice(&bytes).map_err(|_| format!("the {what} is not JSON"))
    };
    let value = json!({
        "header": part(header, "header")?,
        "claims": part(claims, "claims")?,
        "signature": signature,
    });
    serde_json::to_vec_pretty(&value).map_err(|e| e.to_string())
}

fn jwt_encode(text: &str, warnings: &mut Vec<String>) -> Result<Vec<u8>, String> {
    let value: Value = serde_json::from_str(text)
        .map_err(|_| "expected JSON with header, claims and signature".to_string())?;
    let (Some(header), Some(claims)) = (value.get("header"), value.get("claims")) else {
        return Err("expected JSON with header and claims".into());
    };
    let signature = value
        .get("signature")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if signature.is_empty() {
        warnings.push("the token is unsigned".into());
    } else {
        warnings.push("the signature was copied as is and will not match changed claims".into());
    }
    let segment = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap_or_default());
    Ok(format!("{}.{}.{signature}", segment(header), segment(claims)).into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn step(s: &str) -> Step {
        s.parse().expect("step")
    }

    fn one(input: &str, s: &str) -> (String, Vec<String>, Option<String>) {
        let r = run(input.as_bytes(), &[step(s)]).remove(0);
        (
            String::from_utf8_lossy(&r.output).into_owned(),
            r.warnings,
            r.error,
        )
    }

    #[test]
    fn serde_names_match_step_names() {
        for t in Transform::ALL {
            assert_eq!(serde_json::to_value(t).expect("json"), t.name());
        }
    }

    #[test]
    fn steps_parse_from_names() {
        assert_eq!(
            step("base64url-decode"),
            Step {
                transform: Transform::Base64Url,
                direction: Direction::Decode
            }
        );
        assert!("base64".parse::<Step>().is_err());
        assert!("rot13-decode".parse::<Step>().is_err());
    }

    #[test]
    fn chains_run_in_order_and_stop_on_errors() {
        let results = run(
            b"aGVsbG8lMjB3b3JsZA==",
            &[
                step("base64-decode"),
                step("url-decode"),
                step("hex-decode"),
            ],
        );
        assert_eq!(results[0].output, b"hello%20world");
        assert_eq!(results[1].output, b"hello world");
        assert!(results[2].error.is_some());
        assert_eq!(results.len(), 3);

        let stops = run(b"!!!", &[step("base64-decode"), step("url-decode")]);
        assert_eq!(stops.len(), 1, "nothing runs after a failure");
    }

    #[test]
    fn lossy_and_guessed_steps_say_so() {
        assert_eq!(one("aGk", "base64-decode").1, ["padding was missing"]);
        assert_eq!(one("aG k=", "base64-decode").1, ["whitespace was ignored"]);
        assert!(
            one("a-b_", "base64-decode")
                .2
                .is_some_and(|e| e.contains("try base64url"))
        );
        assert_eq!(
            one("100%", "url-decode").1,
            ["malformed % escapes were kept as written"]
        );
        assert_eq!(one("a+b", "url-decode").0, "a+b");
        assert_eq!(one("&bogus; &amp;", "html-decode").0, "&bogus; &");
        assert_eq!(
            one("&bogus;", "html-decode").1,
            ["unknown or invalid entities were kept as written"]
        );
        assert_eq!(
            one("\\q", "unicode-decode").1,
            ["unknown or invalid escapes were kept as written"]
        );
        let binary = run(&[0xff, 0x26], &[step("html-encode")]).remove(0);
        assert_eq!(
            binary.warnings,
            ["the input is not valid UTF-8; invalid bytes were replaced"]
        );
    }

    #[test]
    fn text_escapes_decode() {
        assert_eq!(
            one("&lt;a&#62;&#x27;&euro;", "html-decode").0,
            "<a>'\u{20ac}"
        );
        assert_eq!(
            one("\\u00e9\\x41\\n\\ud83d\\ude00\\u{1F600}", "unicode-decode").0,
            "\u{e9}A\n\u{1F600}\u{1F600}"
        );
        assert_eq!(
            one("<a href=\"x\">", "html-encode").0,
            "&lt;a href=&quot;x&quot;&gt;"
        );
        assert_eq!(
            one("\u{e9}\"\u{1F600}", "unicode-encode").0,
            "\\u00e9\\\"\\ud83d\\ude00"
        );
        assert_eq!(
            one("de:ad be-ef", "hex-decode").1,
            ["spaces and separators were ignored"]
        );
        assert_eq!(one("0x4142", "hex-decode").0, "AB");
        assert!(one("abc", "hex-decode").2.is_some());
    }

    #[test]
    fn compression_round_trips_and_is_bounded() {
        for name in ["gzip", "deflate"] {
            let results = run(
                b"compress me",
                &[
                    step(&format!("{name}-encode")),
                    step(&format!("{name}-decode")),
                ],
            );
            assert_eq!(results[1].output, b"compress me", "{name}");
        }
        let mut raw = flate2::write::DeflateEncoder::new(Vec::new(), Compression::default());
        raw.write_all(b"raw").expect("write");
        let raw = raw.finish().expect("finish");
        let r = run(&raw, &[step("deflate-decode")]).remove(0);
        assert_eq!(
            (r.output.as_slice(), r.warnings.len()),
            (b"raw".as_slice(), 1)
        );

        let bomb = run(&vec![0u8; MAX_OUTPUT + 10], &[step("gzip-encode")]).remove(0);
        let r = run(&bomb.output, &[step("gzip-decode")]).remove(0);
        assert!(r.error.is_some_and(|e| e.contains("larger than")));
        assert!(run(b"not gzip", &[step("gzip-decode")])[0].error.is_some());
    }

    #[test]
    fn tokens_decode_to_json_and_back() {
        let token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln";
        let decoded = run(token.as_bytes(), &[step("jwt-decode")]).remove(0);
        let value: Value = serde_json::from_slice(&decoded.output).expect("json");
        assert_eq!(value["claims"]["sub"], "1");
        assert_eq!(value["signature"], "c2ln");

        let again = run(&decoded.output, &[step("jwt-encode")]).remove(0);
        assert_eq!(again.output, token.as_bytes());
        assert_eq!(again.warnings.len(), 1);

        let unsigned = r#"{"header":{"alg":"none"},"claims":{"admin":true},"signature":""}"#;
        let r = run(unsigned.as_bytes(), &[step("jwt-encode")]).remove(0);
        assert!(String::from_utf8_lossy(&r.output).ends_with('.'));
        assert_eq!(r.warnings, ["the token is unsigned"]);
        assert!(run(b"a.b", &[step("jwt-decode")])[0].error.is_some());
    }

    proptest! {
        #[test]
        fn encoders_round_trip(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            for name in ["url", "base64", "base64url", "hex", "gzip", "deflate"] {
                let r = run(&bytes, &[step(&format!("{name}-encode")), step(&format!("{name}-decode"))]);
                prop_assert_eq!(&r[1].output, &bytes, "{}", name);
                prop_assert!(r[1].warnings.is_empty(), "{} warned: {:?}", name, r[1].warnings);
            }
        }

        #[test]
        fn text_encoders_round_trip(text in "\\PC{0,40}") {
            for name in ["html", "unicode"] {
                let r = run(text.as_bytes(), &[step(&format!("{name}-encode")), step(&format!("{name}-decode"))]);
                prop_assert_eq!(String::from_utf8_lossy(&r[1].output), text.as_str(), "{}", name);
            }
        }

        #[test]
        fn decoders_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            for t in Transform::ALL {
                let _ = run(&bytes, &[Step { transform: t, direction: Direction::Decode }]);
            }
        }
    }
}
