//! Basic authentication on the proxy listener (ADR 0011).

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use krypton_http_model::RequestHead;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::ProxyCredentials;

/// Compares without stopping at the first difference, so the time taken
/// does not reveal how much of a guess was right.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// True if the request carries `Proxy-Authorization: Basic` with exactly
/// these credentials.
pub(crate) fn authorized(head: &RequestHead, credentials: &ProxyCredentials) -> bool {
    let Some(value) = head.header("proxy-authorization") else {
        return false;
    };
    let value = String::from_utf8_lossy(value);
    let mut parts = value.trim().splitn(2, ' ');
    let (Some(scheme), Some(token)) = (parts.next(), parts.next()) else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return false;
    }
    let Ok(decoded) = STANDARD.decode(token.trim()) else {
        return false;
    };
    let expected = format!("{}:{}", credentials.username, credentials.password);
    same(&decoded, expected.as_bytes())
}

/// Answers 407 and asks for Basic credentials.
pub(crate) async fn send_required<W: AsyncWrite + Unpin>(dst: &mut W) -> std::io::Result<()> {
    let body = "KRYPTON proxy: authentication required\n";
    let response = format!(
        "HTTP/1.1 407 Proxy Authentication Required\r\n\
         Proxy-Authenticate: Basic realm=\"KRYPTON\"\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    );
    dst.write_all(response.as_bytes()).await?;
    dst.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use krypton_http_model::parse_request_head;

    fn head(auth: &str) -> RequestHead {
        let text = format!("GET http://a.test/ HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n");
        parse_request_head(text.as_bytes())
            .expect("parse")
            .expect("complete")
    }

    #[test]
    fn only_matching_basic_credentials_pass() {
        let creds: ProxyCredentials = "alice:s3cret".parse().expect("creds");
        let good = STANDARD.encode("alice:s3cret");
        assert!(authorized(&head(&format!("Basic {good}")), &creds));
        assert!(authorized(&head(&format!("basic  {good}")), &creds));
        assert!(!authorized(&head(&format!("Bearer {good}")), &creds));
        assert!(!authorized(
            &head(&format!("Basic {}", STANDARD.encode("alice:wrong"))),
            &creds
        ));
        assert!(!authorized(&head("Basic !!!"), &creds));
        let none = parse_request_head(b"GET http://a.test/ HTTP/1.1\r\n\r\n")
            .expect("parse")
            .expect("complete");
        assert!(!authorized(&none, &creds));
        assert!("nopassword".parse::<ProxyCredentials>().is_err());
        assert!(!format!("{creds:?}").contains("s3cret"));
    }
}
