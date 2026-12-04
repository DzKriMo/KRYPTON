//! Percent-encoding as used in query strings and form bodies.

/// Decodes `%XX` sequences and turns `+` into a space, the way browsers
/// read query strings and form bodies. Malformed escapes are kept as
/// written. Returns the bytes, since the result need not be UTF-8.
pub fn decode_component(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push(h << 4 | l);
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

/// Decodes `%XX` only, leaving `+` alone, as for URL paths.
pub fn decode_percent(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// Encodes a value for a query string or form body so that it reads back
/// as the same bytes with [`decode_component`]: everything except
/// unreserved characters and a few harmless ones becomes `%XX`, including
/// `+`, `&`, `=` and `#`.
pub fn encode_component(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input {
        if b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_'
                    | b'.'
                    | b'~'
                    | b'*'
                    | b'!'
                    | b'('
                    | b')'
                    | b','
                    | b':'
                    | b'@'
                    | b'/'
                    | b'$'
                    | b';'
                    | b'\''
            )
        {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Percent-encodes every byte except unreserved characters (RFC 3986).
pub fn encode_all(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn components_decode_like_browsers() {
        assert_eq!(decode_component("a+b%20c%2B"), b"a b c+");
        assert_eq!(decode_component("100%"), b"100%");
        assert_eq!(decode_component("%zz%4"), b"%zz%4");
        assert_eq!(decode_component("%e2%82%ac"), "\u{20ac}".as_bytes());
        assert_eq!(decode_percent("a+b%2F"), b"a+b/");
        assert_eq!(decode_percent("%"), b"%");
    }

    #[test]
    fn encoding_protects_separators() {
        assert_eq!(encode_component(b"a b&c=d+e#f"), "a%20b%26c%3Dd%2Be%23f");
        assert_eq!(encode_all(b"a/b c"), "a%2Fb%20c");
    }

    proptest! {
        #[test]
        fn encoded_components_round_trip(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            prop_assert_eq!(decode_component(&encode_component(&bytes)), bytes.clone());
            prop_assert_eq!(decode_percent(&encode_all(&bytes)), bytes);
        }
    }
}
