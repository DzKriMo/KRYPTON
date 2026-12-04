use thiserror::Error;

/// Upper bound on header fields in one message head.
pub const MAX_HEADERS: usize = 128;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HeadError {
    #[error("malformed message head: {0}")]
    Malformed(String),
    #[error("message head has more than {MAX_HEADERS} header fields")]
    TooManyHeaders,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    Http10,
    Http11,
}

impl Version {
    pub fn as_str(&self) -> &'static str {
        match self {
            Version::Http10 => "HTTP/1.0",
            Version::Http11 => "HTTP/1.1",
        }
    }

    fn from_minor(minor: Option<u8>) -> Result<Self, HeadError> {
        match minor {
            Some(0) => Ok(Version::Http10),
            Some(1) => Ok(Version::Http11),
            _ => Err(HeadError::Malformed("unsupported HTTP version".into())),
        }
    }
}

/// One header field. The name keeps its original spelling and the value
/// keeps its original bytes, which need not be valid UTF-8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHead {
    pub method: String,
    /// The request target exactly as sent: origin-form, absolute-form,
    /// authority-form or `*`.
    pub target: String,
    pub version: Version,
    pub headers: Vec<Header>,
    /// Length of the head in bytes, including the blank line.
    pub len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHead {
    pub version: Version,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<Header>,
    pub len: usize,
}

/// Returns the length of the head (through the blank line) if `buf`
/// contains a complete one. Accepts bare LF line endings as well as CRLF.
pub fn find_head_end(buf: &[u8]) -> Option<usize> {
    let mut i = 0;
    while let Some(off) = buf[i..].iter().position(|&b| b == b'\n') {
        let nl = i + off;
        let next = nl + 1;
        if buf.get(next) == Some(&b'\n') {
            return Some(next + 1);
        }
        if buf.get(next) == Some(&b'\r') && buf.get(next + 1) == Some(&b'\n') {
            return Some(next + 2);
        }
        i = next;
    }
    None
}

/// Parses a request head. Returns `Ok(None)` if `buf` does not yet hold a
/// complete head.
pub fn parse_request_head(buf: &[u8]) -> Result<Option<RequestHead>, HeadError> {
    let mut storage = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut storage);
    match req.parse(buf).map_err(map_parse_error)? {
        httparse::Status::Partial => Ok(None),
        httparse::Status::Complete(len) => Ok(Some(RequestHead {
            method: req.method.unwrap_or_default().to_string(),
            target: req.path.unwrap_or_default().to_string(),
            version: Version::from_minor(req.version)?,
            headers: collect_headers(req.headers),
            len,
        })),
    }
}

/// Parses a response head. Returns `Ok(None)` if `buf` does not yet hold
/// a complete head.
pub fn parse_response_head(buf: &[u8]) -> Result<Option<ResponseHead>, HeadError> {
    let mut storage = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut res = httparse::Response::new(&mut storage);
    match res.parse(buf).map_err(map_parse_error)? {
        httparse::Status::Partial => Ok(None),
        httparse::Status::Complete(len) => Ok(Some(ResponseHead {
            version: Version::from_minor(res.version)?,
            status: res.code.unwrap_or_default(),
            reason: res.reason.unwrap_or_default().to_string(),
            headers: collect_headers(res.headers),
            len,
        })),
    }
}

fn map_parse_error(e: httparse::Error) -> HeadError {
    match e {
        httparse::Error::TooManyHeaders => HeadError::TooManyHeaders,
        other => HeadError::Malformed(other.to_string()),
    }
}

fn collect_headers(headers: &[httparse::Header<'_>]) -> Vec<Header> {
    headers
        .iter()
        .map(|h| Header {
            name: h.name.to_string(),
            value: h.value.to_vec(),
        })
        .collect()
}

/// Iterates over the values of every header called `name`, ignoring case.
pub(crate) fn values<'a>(
    headers: &'a [Header],
    name: &str,
) -> impl Iterator<Item = &'a [u8]> + use<'a> {
    let name = name.to_ascii_lowercase();
    headers
        .iter()
        .filter(move |h| h.name.eq_ignore_ascii_case(&name))
        .map(|h| h.value.as_slice())
}

/// Comma-separated list elements across all `name` headers, trimmed and
/// lowercased.
pub(crate) fn list_tokens(headers: &[Header], name: &str) -> Vec<String> {
    values(headers, name)
        .flat_map(|v| v.split(|&b| b == b','))
        .map(|t| String::from_utf8_lossy(t).trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect()
}

fn persistent(version: Version, headers: &[Header]) -> bool {
    let tokens = list_tokens(headers, "connection");
    match version {
        Version::Http11 => !tokens.iter().any(|t| t == "close"),
        Version::Http10 => tokens.iter().any(|t| t == "keep-alive"),
    }
}

impl RequestHead {
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        values(&self.headers, name).next()
    }

    /// Whether the client expects the connection to stay open after this
    /// exchange.
    pub fn keeps_alive(&self) -> bool {
        persistent(self.version, &self.headers)
    }
}

impl ResponseHead {
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        values(&self.headers, name).next()
    }

    pub fn keeps_alive(&self) -> bool {
        persistent(self.version, &self.headers)
    }

    pub fn is_informational(&self) -> bool {
        (100..200).contains(&self.status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_head_end_with_crlf_and_lf() {
        assert_eq!(
            find_head_end(b"GET / HTTP/1.1\r\nA: b\r\n\r\nbody"),
            Some(24)
        );
        assert_eq!(find_head_end(b"GET / HTTP/1.1\nA: b\n\nbody"), Some(21));
        assert_eq!(find_head_end(b"GET / HTTP/1.1\r\nA: b\r\n"), None);
        assert_eq!(find_head_end(b""), None);
    }

    #[test]
    fn parses_request_head_and_keeps_header_spelling() {
        let raw = b"POST http://example.com/a?b=1 HTTP/1.1\r\nHost: example.com\r\nX-Odd-CASE: \xff\r\n\r\nrest";
        let head = parse_request_head(raw).expect("valid").expect("complete");
        assert_eq!(head.method, "POST");
        assert_eq!(head.target, "http://example.com/a?b=1");
        assert_eq!(head.version, Version::Http11);
        assert_eq!(head.headers[1].name, "X-Odd-CASE");
        assert_eq!(head.headers[1].value, vec![0xff]);
        assert_eq!(head.header("x-odd-case"), Some(&[0xffu8][..]));
        assert_eq!(&raw[head.len..], b"rest");
    }

    #[test]
    fn partial_and_malformed_heads() {
        assert_eq!(parse_request_head(b"GET / HTTP/1.1\r\nHost: a"), Ok(None));
        assert!(parse_request_head(b"GET / HTTP/1.1\r\nBad Header\r\n\r\n").is_err());
        assert!(parse_request_head(b"\x00\x01\x02 / HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_response_head(b"HTTP/1.1 abc OK\r\n\r\n").is_err());
    }

    #[test]
    fn too_many_headers_is_reported() {
        let mut raw = b"GET / HTTP/1.1\r\n".to_vec();
        for i in 0..=MAX_HEADERS {
            raw.extend_from_slice(format!("H{i}: v\r\n").as_bytes());
        }
        raw.extend_from_slice(b"\r\n");
        assert_eq!(parse_request_head(&raw), Err(HeadError::TooManyHeaders));
    }

    #[test]
    fn connection_persistence() {
        let h11 = parse_request_head(b"GET / HTTP/1.1\r\n\r\n")
            .expect("ok")
            .expect("complete");
        assert!(h11.keeps_alive());
        let close = parse_request_head(b"GET / HTTP/1.1\r\nConnection: keep-alive, Close\r\n\r\n")
            .expect("ok")
            .expect("complete");
        assert!(!close.keeps_alive());
        let h10 = parse_request_head(b"GET / HTTP/1.0\r\n\r\n")
            .expect("ok")
            .expect("complete");
        assert!(!h10.keeps_alive());
        let h10ka = parse_request_head(b"GET / HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n")
            .expect("ok")
            .expect("complete");
        assert!(h10ka.keeps_alive());
    }
}
