//! Finding and decoding JSON Web Tokens. Signatures are never checked:
//! KRYPTON has no keys, and a decoded token is shown as untrusted data.

use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use serde::Serialize;
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Most tokens reported from one message.
const MAX_TOKENS: usize = 10;

/// A decoded token.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Jwt {
    pub token: String,
    /// Where it was found, such as `header Authorization` or `body`.
    pub location: String,
    pub header: Value,
    pub claims: Value,
    pub alg: Option<String>,
    pub signed: bool,
    /// `exp`, `iat` and `nbf` as times.
    pub times: Vec<(String, String)>,
    /// Plain observations: unsigned, expired, not yet valid.
    pub notes: Vec<String>,
}

/// Decodes base64url, with or without padding.
pub fn decode_base64url(segment: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(segment)
        .or_else(|_| URL_SAFE.decode(segment))
        .ok()
}

/// Decodes one token, or `None` if it is not a JWT. `now` decides whether
/// it has expired.
pub fn decode(token: &str, location: &str, now: OffsetDateTime) -> Option<Jwt> {
    let mut parts = token.split('.');
    let (header, claims, signature) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let header: Value = serde_json::from_slice(&decode_base64url(header)?).ok()?;
    let alg = header.get("alg")?.as_str().map(str::to_string);
    let claims: Value = serde_json::from_slice(&decode_base64url(claims)?).ok()?;
    if !claims.is_object() {
        return None;
    }

    let mut notes = Vec::new();
    let signed = !signature.is_empty();
    if alg
        .as_deref()
        .is_some_and(|a| a.eq_ignore_ascii_case("none"))
    {
        notes.push("alg is none: the token is not signed".to_string());
    } else if !signed {
        notes.push("the signature is empty".to_string());
    }
    let mut times = Vec::new();
    for claim in ["iat", "nbf", "exp"] {
        let Some(seconds) = claims.get(claim).and_then(Value::as_i64) else {
            continue;
        };
        let Ok(at) = OffsetDateTime::from_unix_timestamp(seconds) else {
            continue;
        };
        times.push((claim.to_string(), at.format(&Rfc3339).unwrap_or_default()));
        match claim {
            "exp" if at <= now => notes.push("expired".to_string()),
            "nbf" if at > now => notes.push("not valid yet".to_string()),
            _ => {}
        }
    }
    Some(Jwt {
        token: token.to_string(),
        location: location.to_string(),
        header,
        claims,
        alg,
        signed,
        times,
        notes,
    })
}

fn is_segment_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'='
}

/// Finds tokens in `text`. Every JWT header starts with `{"`, which is
/// `eyJ` in base64url, so candidates start there. `locate` names where a
/// match at a byte offset sits.
pub fn find(text: &str, now: OffsetDateTime, locate: impl Fn(usize) -> String) -> Vec<Jwt> {
    let bytes = text.as_bytes();
    let mut found: Vec<Jwt> = Vec::new();
    let mut from = 0;
    while let Some(offset) = text[from..].find("eyJ") {
        let start = from + offset;
        // Part of a longer word, not the start of a token.
        // `=` may end a padded segment but never precedes a token, so a
        // token right after `?t=` still counts.
        if start > 0 && is_segment_byte(bytes[start - 1]) && bytes[start - 1] != b'=' {
            from = start + 3;
            continue;
        }
        let mut end = start;
        let mut dots = 0;
        while end < bytes.len() && (is_segment_byte(bytes[end]) || bytes[end] == b'.') {
            if bytes[end] == b'.' {
                dots += 1;
            }
            end += 1;
        }
        from = end.max(start + 3);
        if dots != 2 {
            continue;
        }
        let token = &text[start..end];
        if found.iter().any(|j| j.token == token) {
            continue;
        }
        if let Some(jwt) = decode(token, &locate(start), now) {
            found.push(jwt);
            if found.len() == MAX_TOKENS {
                break;
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    fn token(header: &str, claims: &str, signature: &str) -> String {
        format!(
            "{}.{}.{signature}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims)
        )
    }

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time")
    }

    #[test]
    fn tokens_decode_with_times_and_notes() {
        let t = token(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            r#"{"sub":"42","role":"user","iat":1700000000,"exp":1700003600}"#,
            "c2ln",
        );
        let jwt = decode(&t, "header Authorization", now()).expect("jwt");
        assert_eq!(jwt.alg.as_deref(), Some("HS256"));
        assert_eq!(jwt.claims["role"], "user");
        assert!(jwt.signed);
        assert_eq!(jwt.times[0], ("iat".into(), "2023-11-14T22:13:20Z".into()));
        assert_eq!(jwt.notes, ["expired"]);
    }

    #[test]
    fn unsigned_tokens_are_called_out() {
        let t = token(r#"{"alg":"none"}"#, r#"{"admin":true}"#, "");
        let jwt = decode(&t, "body", now()).expect("jwt");
        assert!(!jwt.signed);
        assert_eq!(jwt.notes, ["alg is none: the token is not signed"]);
    }

    #[test]
    fn non_tokens_are_ignored() {
        assert!(decode("a.b.c", "", now()).is_none());
        assert!(decode("eyJhIjoxfQ.eyJiIjoyfQ.x.y", "", now()).is_none());
        let no_alg = token(r#"{"typ":"JWT"}"#, r#"{"a":1}"#, "s");
        assert!(decode(&no_alg, "", now()).is_none());
    }

    #[test]
    fn tokens_are_found_in_text() {
        let a = token(r#"{"alg":"HS256"}"#, r#"{"n":1}"#, "c2ln");
        let b = token(r#"{"alg":"RS256"}"#, r#"{"n":2}"#, "c2ln");
        let text = format!(
            "GET /?t={a} HTTP/1.1\nAuthorization: Bearer {b}\nCookie: x=prefixeyJnot\n\n{{\"token\":\"{a}\"}}"
        );
        let found = find(&text, now(), |at| format!("at {at}"));
        assert_eq!(
            found.len(),
            2,
            "the repeat of the first token is reported once"
        );
        assert_eq!(found[0].claims["n"], 1);
        assert_eq!(found[1].alg.as_deref(), Some("RS256"));
        assert_eq!(found[0].location, "at 8");
    }
}
