//! Turning one exchange into a site map observation (ADR 0007). Pure
//! functions over bytes already in memory; nothing here touches storage.

use std::collections::BTreeSet;

use krypton_domain::{EndpointKey, ExchangeId, Observation, ParamLocation};
use krypton_http_model::{find_head_end, parse_chunk_size};
use time::OffsetDateTime;
use url::Url;

/// Deepest JSON nesting whose names are recorded.
const MAX_JSON_DEPTH: usize = 5;
/// Most parameter names taken from one exchange.
const MAX_NAMES: usize = 200;
/// Shortest mixed token treated as an identifier.
const MIN_TOKEN_LEN: usize = 24;

/// What the site map needs to know about an exchange.
pub struct ExchangeView<'a> {
    pub exchange: ExchangeId,
    pub method: &'a str,
    pub url: &'a str,
    pub at: OffsetDateTime,
    pub status: Option<u16>,
    pub request: &'a [u8],
    pub response: Option<&'a [u8]>,
}

/// Returns `None` for exchanges that are not requests to an HTTP(S) URL,
/// such as CONNECT tunnels.
pub fn observe(view: &ExchangeView<'_>) -> Option<Observation> {
    if view.method.eq_ignore_ascii_case("CONNECT") {
        return None;
    }
    let url = Url::parse(view.url).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let key = EndpointKey {
        scheme: url.scheme().to_string(),
        host: url
            .host_str()?
            .trim_matches(['[', ']'])
            .to_ascii_lowercase(),
        port: url.port_or_known_default()?,
        method: view.method.to_ascii_uppercase(),
        path: path_template(url.path()),
    };

    let mut names = Names::default();
    for (name, _) in url.query_pairs() {
        names.add(ParamLocation::Query, &name);
    }
    let (headers, body) = split_message(view.request);
    for value in header_values(headers, "cookie") {
        for pair in value.split(';') {
            let name = pair.split('=').next().unwrap_or_default().trim();
            names.add(ParamLocation::Cookie, name);
        }
    }
    let body = if header_values(headers, "transfer-encoding")
        .any(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        dechunk(body)
    } else {
        body.to_vec()
    };
    if let Some(media) = header_values(headers, "content-type").next() {
        body_names(&media, &body, &mut names);
    }

    let content_type = view.response.and_then(|response| {
        let (headers, _) = split_message(response);
        header_values(headers, "content-type")
            .next()
            .map(|v| media_type(&v))
            .filter(|m| !m.is_empty())
    });

    Some(Observation {
        key,
        url: view.url.to_string(),
        exchange: view.exchange,
        at: view.at,
        status: view.status,
        content_type,
        params: names.into_vec(),
    })
}

/// Replaces identifier-like path segments with placeholders.
pub fn path_template(path: &str) -> String {
    if path.is_empty() {
        return "/".to_string();
    }
    path.split('/')
        .map(|segment| placeholder(segment).unwrap_or(segment))
        .collect::<Vec<_>>()
        .join("/")
}

fn placeholder(segment: &str) -> Option<&'static str> {
    if segment.is_empty() {
        return None;
    }
    let bytes = segment.as_bytes();
    if bytes.iter().all(u8::is_ascii_digit) {
        return Some("{n}");
    }
    if is_uuid(segment) {
        return Some("{uuid}");
    }
    if bytes.len() >= 16 && bytes.iter().all(u8::is_ascii_hexdigit) {
        return Some("{hex}");
    }
    let token_chars = bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_');
    if bytes.len() >= MIN_TOKEN_LEN
        && token_chars
        && bytes.iter().any(u8::is_ascii_digit)
        && bytes.iter().any(u8::is_ascii_alphabetic)
    {
        return Some("{token}");
    }
    None
}

fn is_uuid(s: &str) -> bool {
    let groups: Vec<&str> = s.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(g, len)| g.len() == len && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Distinct names in the order first seen, capped.
#[derive(Default)]
struct Names {
    seen: BTreeSet<(ParamLocation, String)>,
    order: Vec<(ParamLocation, String)>,
}

impl Names {
    fn add(&mut self, location: ParamLocation, name: &str) {
        if name.is_empty() || self.order.len() >= MAX_NAMES {
            return;
        }
        let entry = (location, name.to_string());
        if self.seen.insert(entry.clone()) {
            self.order.push(entry);
        }
    }

    fn into_vec(self) -> Vec<(ParamLocation, String)> {
        self.order
    }
}

/// Splits a stored message into its header lines (without the start line)
/// and body. A message without a complete head is all head.
pub(crate) fn split_message(message: &[u8]) -> (&[u8], &[u8]) {
    let head_end = find_head_end(message).unwrap_or(message.len());
    let (head, body) = message.split_at(head_end);
    let headers = head
        .iter()
        .position(|&b| b == b'\n')
        .map_or(&head[..0], |i| &head[i + 1..]);
    (headers, body)
}

/// Values of every header called `name`, trimmed.
pub(crate) fn header_values<'a>(
    headers: &'a [u8],
    name: &'a str,
) -> impl Iterator<Item = String> + 'a {
    headers.split(|&b| b == b'\n').filter_map(move |line| {
        let line = String::from_utf8_lossy(line);
        let (n, v) = line.split_once(':')?;
        n.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_string())
    })
}

fn media_type(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
}

fn body_names(content_type: &str, body: &[u8], names: &mut Names) {
    let media = media_type(content_type);
    if media == "application/x-www-form-urlencoded" {
        for (name, _) in url::form_urlencoded::parse(body) {
            names.add(ParamLocation::Form, &name);
        }
    } else if media == "application/json" || media.ends_with("+json") {
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) {
            json_names(&value, "", 0, names);
        }
    } else if media == "multipart/form-data" {
        multipart_names(body, names);
    }
}

/// Dotted paths of object keys; array elements add `[]`.
fn json_names(value: &serde_json::Value, prefix: &str, depth: usize, names: &mut Names) {
    if depth >= MAX_JSON_DEPTH {
        return;
    }
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                let path = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                names.add(ParamLocation::Json, &path);
                json_names(child, &path, depth + 1, names);
            }
        }
        serde_json::Value::Array(items) => {
            let path = format!("{prefix}[]");
            for item in items {
                json_names(item, &path, depth + 1, names);
            }
        }
        _ => {}
    }
}

/// Field names from `Content-Disposition: form-data; name="..."` lines.
fn multipart_names(body: &[u8], names: &mut Names) {
    for line in body.split(|&b| b == b'\n') {
        let line = String::from_utf8_lossy(line);
        let Some((header, value)) = line.split_once(':') else {
            continue;
        };
        if !header.trim().eq_ignore_ascii_case("content-disposition") {
            continue;
        }
        for part in value.split(';') {
            if let Some(name) = part.trim().strip_prefix("name=") {
                names.add(ParamLocation::Multipart, name.trim().trim_matches('"'));
            }
        }
    }
}

/// Joins the data of a chunked body, stopping quietly where the body is
/// cut short or malformed.
pub(crate) fn dechunk(mut body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(line_end) = body.iter().position(|&b| b == b'\n') else {
            return out;
        };
        let Ok(size) = parse_chunk_size(&body[..=line_end]) else {
            return out;
        };
        body = &body[line_end + 1..];
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        if size == 0 {
            return out;
        }
        let take = size.min(body.len());
        out.extend_from_slice(&body[..take]);
        if take < size {
            return out;
        }
        body = &body[take..];
        body = body
            .strip_prefix(b"\r\n")
            .or_else(|| body.strip_prefix(b"\n"))
            .unwrap_or(body);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view<'a>(method: &'a str, url: &'a str, request: &'a [u8]) -> ExchangeView<'a> {
        ExchangeView {
            exchange: ExchangeId::new(),
            method,
            url,
            at: OffsetDateTime::UNIX_EPOCH,
            status: Some(200),
            request,
            response: Some(
                b"HTTP/1.1 200 OK\r\nContent-Type: Application/JSON; charset=utf-8\r\n\r\n{}",
            ),
        }
    }

    fn params(o: &Observation) -> Vec<String> {
        o.params.iter().map(|(l, n)| format!("{l}:{n}")).collect()
    }

    #[test]
    fn identifier_segments_become_placeholders() {
        let cases = [
            ("", "/"),
            ("/", "/"),
            ("/users/42/orders", "/users/{n}/orders"),
            ("/a/0b6a1c2e-1111-4222-8333-444455556666", "/a/{uuid}"),
            ("/obj/5f2b8c9d1e3a4b5c6d7e8f90", "/obj/{hex}"),
            ("/s/Ab3dEf6hIj9kLm2nOp5qRs8t", "/s/{token}"),
            ("/users/alice/", "/users/alice/"),
            ("/v1/deadbeef", "/v1/deadbeef"),
            ("/static/app.min.js", "/static/app.min.js"),
            ("/a%2Fb/7", "/a%2Fb/{n}"),
        ];
        for (path, template) in cases {
            assert_eq!(path_template(path), template, "{path}");
        }
    }

    #[test]
    fn query_cookie_and_form_names_are_collected() {
        let request = b"POST /login?next=/home&next=/x HTTP/1.1\r\nHost: shop.test\r\n\
            Cookie: session=abc; theme=dark\r\n\
            Content-Type: application/x-www-form-urlencoded\r\n\r\nuser=a&pass=b";
        let o = observe(&view(
            "post",
            "https://Shop.test/login?next=/home&next=/x",
            request,
        ))
        .expect("observed");
        assert_eq!(o.key.method, "POST");
        assert_eq!((o.key.host.as_str(), o.key.port), ("shop.test", 443));
        assert_eq!(
            params(&o),
            [
                "query:next",
                "cookie:session",
                "cookie:theme",
                "form:user",
                "form:pass"
            ]
        );
        assert_eq!(o.content_type.as_deref(), Some("application/json"));
    }

    #[test]
    fn json_names_are_dotted_paths() {
        let request = b"PUT /cart HTTP/2\r\ncontent-type: application/vnd.api+json\r\n\r\n\
            {\"items\":[{\"id\":1,\"qty\":2}],\"user\":{\"address\":{\"city\":\"x\"}}}";
        let o = observe(&view("PUT", "https://shop.test/cart", request)).expect("observed");
        assert_eq!(
            params(&o),
            [
                "json:items",
                "json:items[].id",
                "json:items[].qty",
                "json:user",
                "json:user.address",
                "json:user.address.city"
            ]
        );
    }

    #[test]
    fn deep_json_stops_at_the_depth_limit() {
        let request = b"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n\
            {\"a\":{\"b\":{\"c\":{\"d\":{\"e\":{\"f\":1}}}}}}";
        let o = observe(&view("POST", "http://a.test/", request)).expect("observed");
        assert_eq!(
            params(&o).last().map(String::as_str),
            Some("json:a.b.c.d.e")
        );
    }

    #[test]
    fn multipart_and_chunked_bodies_are_read() {
        let multipart = b"POST /up HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=X\r\n\r\n\
            --X\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhi\r\n\
            --X\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\ndata\r\n--X--\r\n";
        let o = observe(&view("POST", "http://a.test/up", multipart)).expect("observed");
        assert_eq!(params(&o), ["multipart:title", "multipart:file"]);

        let chunked = b"POST /f HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\
            Content-Type: application/x-www-form-urlencoded\r\n\r\n4\r\na=1&\r\n3\r\nb=2\r\n0\r\n\r\n";
        let o = observe(&view("POST", "http://a.test/f", chunked)).expect("observed");
        assert_eq!(params(&o), ["form:a", "form:b"]);
    }

    #[test]
    fn tunnels_and_unparseable_urls_are_skipped() {
        assert!(observe(&view("CONNECT", "shop.test:443", b"")).is_none());
        assert!(observe(&view("GET", "not a url", b"")).is_none());
        assert!(observe(&view("GET", "ftp://a.test/x", b"")).is_none());
    }

    #[test]
    fn broken_bodies_give_fewer_names_not_errors() {
        let request = b"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"cut";
        let o = observe(&view("POST", "http://a.test/", request)).expect("observed");
        assert!(o.params.is_empty());
        assert_eq!(dechunk(b"zz\r\nabc"), b"");
        assert_eq!(dechunk(b"10\r\nshort"), b"short");
    }
}
