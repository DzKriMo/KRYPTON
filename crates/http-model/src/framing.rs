//! Where does a message body end? Implements the rules from RFC 9112
//! section 6.3. Getting this wrong in a proxy is how request smuggling
//! happens, so ambiguous requests are rejected rather than guessed at.

use thiserror::Error;

use crate::head::{RequestHead, ResponseHead, Version, list_tokens, values};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// The message has no body.
    None,
    /// The body is exactly this many bytes.
    Length(u64),
    /// The body uses chunked transfer coding.
    Chunked,
    /// The body runs until the sender closes the connection. Only valid
    /// for responses.
    UntilClose,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FramingError {
    #[error("Content-Length `{0}` is not a valid length")]
    InvalidContentLength(String),
    #[error("conflicting Content-Length values")]
    ConflictingContentLength,
    #[error("request has both Transfer-Encoding and Content-Length")]
    TransferEncodingWithContentLength,
    #[error("request Transfer-Encoding does not end in chunked: `{0}`")]
    UnchunkedRequest(String),
    #[error("HTTP/1.0 request uses Transfer-Encoding")]
    TransferEncodingInHttp10,
}

impl RequestHead {
    pub fn framing(&self) -> Result<Framing, FramingError> {
        let codings = list_tokens(&self.headers, "transfer-encoding");
        let length = content_length(&self.headers)?;
        if !codings.is_empty() {
            if self.version == Version::Http10 {
                return Err(FramingError::TransferEncodingInHttp10);
            }
            if length.is_some() {
                return Err(FramingError::TransferEncodingWithContentLength);
            }
            return if codings.last().is_some_and(|c| c == "chunked") {
                Ok(Framing::Chunked)
            } else {
                Err(FramingError::UnchunkedRequest(codings.join(", ")))
            };
        }
        Ok(match length {
            Some(0) | None => Framing::None,
            Some(n) => Framing::Length(n),
        })
    }
}

impl ResponseHead {
    /// `request_method` is the method of the request this response answers;
    /// responses to HEAD never have a body.
    pub fn framing(&self, request_method: &str) -> Result<Framing, FramingError> {
        if request_method.eq_ignore_ascii_case("HEAD")
            || self.is_informational()
            || self.status == 204
            || self.status == 304
        {
            return Ok(Framing::None);
        }
        let codings = list_tokens(&self.headers, "transfer-encoding");
        if !codings.is_empty() {
            // Transfer-Encoding overrides Content-Length in a response.
            return Ok(if codings.last().is_some_and(|c| c == "chunked") {
                Framing::Chunked
            } else {
                Framing::UntilClose
            });
        }
        Ok(match content_length(&self.headers)? {
            Some(0) => Framing::None,
            Some(n) => Framing::Length(n),
            None => Framing::UntilClose,
        })
    }
}

/// Reads Content-Length. Repeated identical values (`5, 5`) are allowed,
/// different ones are an error.
fn content_length(headers: &[crate::Header]) -> Result<Option<u64>, FramingError> {
    let mut found: Option<u64> = None;
    for raw in values(headers, "content-length") {
        for part in raw.split(|&b| b == b',') {
            let text = String::from_utf8_lossy(part);
            let text = text.trim();
            if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                return Err(FramingError::InvalidContentLength(text.to_string()));
            }
            let n: u64 = text
                .parse()
                .map_err(|_| FramingError::InvalidContentLength(text.to_string()))?;
            match found {
                Some(prev) if prev != n => return Err(FramingError::ConflictingContentLength),
                _ => found = Some(n),
            }
        }
    }
    Ok(found)
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ChunkError {
    #[error("chunk size line is not valid hex: `{0}`")]
    InvalidSize(String),
    #[error("chunk size has too many digits")]
    TooLarge,
}

/// Parses a chunk size line such as `1a;ext=1\r\n` and returns the size.
pub fn parse_chunk_size(line: &[u8]) -> Result<u64, ChunkError> {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let size = line.split(|&b| b == b';').next().unwrap_or_default();
    let size = trim_whitespace(size);
    let invalid = || ChunkError::InvalidSize(String::from_utf8_lossy(line).into_owned());
    if size.is_empty() || !size.iter().all(u8::is_ascii_hexdigit) {
        return Err(invalid());
    }
    if size.len() > 16 {
        return Err(ChunkError::TooLarge);
    }
    let text = std::str::from_utf8(size).map_err(|_| invalid())?;
    u64::from_str_radix(text, 16).map_err(|_| invalid())
}

fn trim_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = bytes {
        bytes = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = bytes {
        bytes = rest;
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse_request_head, parse_response_head};

    fn req(raw: &str) -> Result<Framing, FramingError> {
        parse_request_head(raw.as_bytes())
            .expect("valid head")
            .expect("complete head")
            .framing()
    }

    fn res(raw: &str, method: &str) -> Result<Framing, FramingError> {
        parse_response_head(raw.as_bytes())
            .expect("valid head")
            .expect("complete head")
            .framing(method)
    }

    #[test]
    fn request_without_length_has_no_body() {
        assert_eq!(req("GET / HTTP/1.1\r\n\r\n"), Ok(Framing::None));
        assert_eq!(
            req("POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n"),
            Ok(Framing::None)
        );
    }

    #[test]
    fn request_lengths() {
        assert_eq!(
            req("POST / HTTP/1.1\r\nContent-Length: 12\r\n\r\n"),
            Ok(Framing::Length(12))
        );
        assert_eq!(
            req("POST / HTTP/1.1\r\nContent-Length: 5, 5\r\nContent-Length: 5\r\n\r\n"),
            Ok(Framing::Length(5))
        );
        assert_eq!(
            req("POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n"),
            Err(FramingError::ConflictingContentLength)
        );
        for bad in ["-1", "+5", "0x10", "1 2", "", "99999999999999999999999"] {
            assert!(
                matches!(
                    req(&format!("POST / HTTP/1.1\r\nContent-Length: {bad}\r\n\r\n")),
                    Err(FramingError::InvalidContentLength(_))
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn request_transfer_encoding() {
        assert_eq!(
            req("POST / HTTP/1.1\r\nTransfer-Encoding: gzip, Chunked\r\n\r\n"),
            Ok(Framing::Chunked)
        );
        assert_eq!(
            req("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n"),
            Err(FramingError::TransferEncodingWithContentLength)
        );
        assert!(matches!(
            req("POST / HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n\r\n"),
            Err(FramingError::UnchunkedRequest(_))
        ));
        assert_eq!(
            req("POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n"),
            Err(FramingError::TransferEncodingInHttp10)
        );
    }

    #[test]
    fn response_framing() {
        assert_eq!(
            res("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n", "GET"),
            Ok(Framing::Length(3))
        );
        assert_eq!(
            res("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n", "HEAD"),
            Ok(Framing::None)
        );
        assert_eq!(
            res("HTTP/1.1 204 No Content\r\n\r\n", "GET"),
            Ok(Framing::None)
        );
        assert_eq!(
            res("HTTP/1.1 304 Not Modified\r\n\r\n", "GET"),
            Ok(Framing::None)
        );
        assert_eq!(
            res("HTTP/1.1 100 Continue\r\n\r\n", "POST"),
            Ok(Framing::None)
        );
        assert_eq!(
            res("HTTP/1.1 200 OK\r\n\r\n", "GET"),
            Ok(Framing::UntilClose)
        );
        assert_eq!(
            res(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 9\r\n\r\n",
                "GET"
            ),
            Ok(Framing::Chunked)
        );
        assert_eq!(
            res("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", "GET"),
            Ok(Framing::UntilClose)
        );
    }

    #[test]
    fn chunk_sizes() {
        assert_eq!(parse_chunk_size(b"0\r\n"), Ok(0));
        assert_eq!(parse_chunk_size(b"1A\r\n"), Ok(26));
        assert_eq!(parse_chunk_size(b"ff ;name=value\r\n"), Ok(255));
        assert_eq!(parse_chunk_size(b"10\n"), Ok(16));
        assert!(parse_chunk_size(b"\r\n").is_err());
        assert!(parse_chunk_size(b"-1\r\n").is_err());
        assert!(parse_chunk_size(b"0x10\r\n").is_err());
        assert_eq!(
            parse_chunk_size(b"10000000000000000\r\n"),
            Err(ChunkError::TooLarge)
        );
    }
}
