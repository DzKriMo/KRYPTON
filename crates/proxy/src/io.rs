//! Framing-aware relaying between two streams.

use std::io::{Error, ErrorKind, Result};
use std::time::Duration;

use krypton_http_model::{Framing, parse_chunk_size};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::capture::Capture;

/// Longest chunk-size or trailer line accepted inside a chunked body.
const MAX_CHUNK_LINE: usize = 4096;
/// Most trailer fields accepted after the last chunk.
const MAX_TRAILERS: usize = 64;
/// Most blank lines tolerated before a request line (RFC 9112 2.2).
const MAX_LEADING_BLANK_LINES: usize = 4;

pub async fn timed<T>(limit: Duration, fut: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(limit, fut)
        .await
        .map_err(|_| Error::new(ErrorKind::TimedOut, "timed out waiting for data"))?
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::InvalidData, message.into())
}

/// Reads one line including its `\n`. Fails if the line is longer than
/// `max` or the stream ends first.
async fn read_line<R: AsyncBufRead + Unpin>(
    src: &mut R,
    max: usize,
    idle: Duration,
) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    timed(
        idle,
        (&mut *src).take(max as u64).read_until(b'\n', &mut line),
    )
    .await?;
    if line.ends_with(b"\n") {
        Ok(line)
    } else if line.len() >= max {
        Err(invalid(format!("line longer than {max} bytes")))
    } else {
        Err(Error::new(
            ErrorKind::UnexpectedEof,
            "stream ended mid-line",
        ))
    }
}

fn is_blank(line: &[u8]) -> bool {
    line == b"\r\n" || line == b"\n"
}

/// Reads a message head through its blank line. Returns `Ok(None)` if the
/// peer closed (or went idle) before sending anything.
pub async fn read_head<R: AsyncBufRead + Unpin>(
    src: &mut R,
    max: usize,
    idle: Duration,
) -> Result<Option<Vec<u8>>> {
    let mut head = Vec::new();
    let mut skipped = 0;
    loop {
        let room = max.saturating_sub(head.len()).max(1);
        let line = match read_line(src, room, idle).await {
            Ok(line) => line,
            Err(e)
                if head.is_empty()
                    && matches!(e.kind(), ErrorKind::UnexpectedEof | ErrorKind::TimedOut) =>
            {
                return Ok(None);
            }
            Err(e) if e.kind() == ErrorKind::InvalidData => {
                return Err(invalid(format!("message head larger than {max} bytes")));
            }
            Err(e) => return Err(e),
        };
        if head.is_empty() && is_blank(&line) {
            skipped += 1;
            if skipped > MAX_LEADING_BLANK_LINES {
                return Err(invalid("too many blank lines before the start line"));
            }
            continue;
        }
        let done = is_blank(&line);
        head.extend_from_slice(&line);
        if done {
            return Ok(Some(head));
        }
    }
}

/// Copies one message body from `src` to `dst`, following `framing` and
/// recording what passes through. Bytes are relayed exactly as received;
/// chunked bodies are not decoded.
pub async fn relay_body<R, W>(
    src: &mut R,
    dst: &mut W,
    framing: Framing,
    capture: &mut Capture,
    idle: Duration,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    match framing {
        Framing::None => Ok(()),
        Framing::Length(n) => relay_exact(src, dst, n, capture, idle).await,
        Framing::Chunked => relay_chunked(src, dst, capture, idle).await,
        Framing::UntilClose => loop {
            let buf = timed(idle, src.fill_buf()).await?;
            if buf.is_empty() {
                return Ok(());
            }
            let n = buf.len();
            dst.write_all(buf).await?;
            capture.push(buf);
            src.consume(n);
        },
    }
}

async fn relay_exact<R, W>(
    src: &mut R,
    dst: &mut W,
    mut remaining: u64,
    capture: &mut Capture,
    idle: Duration,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    while remaining > 0 {
        let buf = timed(idle, src.fill_buf()).await?;
        if buf.is_empty() {
            return Err(Error::new(
                ErrorKind::UnexpectedEof,
                format!("body ended with {remaining} bytes still expected"),
            ));
        }
        let take = buf
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        dst.write_all(&buf[..take]).await?;
        capture.push(&buf[..take]);
        src.consume(take);
        remaining -= take as u64;
    }
    Ok(())
}

async fn relay_chunked<R, W>(
    src: &mut R,
    dst: &mut W,
    capture: &mut Capture,
    idle: Duration,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let line = read_line(src, MAX_CHUNK_LINE, idle).await?;
        dst.write_all(&line).await?;
        capture.push(&line);
        let size = parse_chunk_size(&line).map_err(|e| invalid(e.to_string()))?;

        if size == 0 {
            for _ in 0..=MAX_TRAILERS {
                let trailer = read_line(src, MAX_CHUNK_LINE, idle).await?;
                dst.write_all(&trailer).await?;
                capture.push(&trailer);
                if is_blank(&trailer) {
                    return Ok(());
                }
            }
            return Err(invalid("too many trailer fields"));
        }

        relay_exact(src, dst, size, capture, idle).await?;
        let end = read_line(src, 2, idle).await?;
        if !is_blank(&end) {
            return Err(invalid("chunk data not followed by a line break"));
        }
        dst.write_all(&end).await?;
        capture.push(&end);
    }
}

/// Sends a short plain-text error response generated by the proxy itself.
pub async fn send_error<W: AsyncWrite + Unpin>(
    dst: &mut W,
    status: u16,
    message: &str,
) -> Result<()> {
    let reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        502 => "Bad Gateway",
        504 => "Gateway Timeout",
        _ => "Proxy Error",
    };
    let body = format!("KRYPTON proxy: {message}\n");
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\n\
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

    const IDLE: Duration = Duration::from_secs(1);

    async fn relay(input: &[u8], framing: Framing) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut src = input;
        let mut dst = Vec::new();
        let mut capture = Capture::new(usize::MAX);
        relay_body(&mut src, &mut dst, framing, &mut capture, IDLE).await?;
        Ok((dst, src.to_vec()))
    }

    #[tokio::test]
    async fn chunked_body_is_relayed_verbatim_and_stops_at_the_end() {
        let body = b"4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Trailer: 1\r\n\r\n";
        let mut input = body.to_vec();
        input.extend_from_slice(b"NEXT REQUEST");
        let (out, rest) = relay(&input, Framing::Chunked).await.expect("relay");
        assert_eq!(out, body);
        assert_eq!(rest, b"NEXT REQUEST");
    }

    #[tokio::test]
    async fn chunked_body_errors() {
        assert!(relay(b"zz\r\n", Framing::Chunked).await.is_err());
        assert!(
            relay(b"4\r\nWikiXX\r\n0\r\n\r\n", Framing::Chunked)
                .await
                .is_err()
        );
        assert!(relay(b"4\r\nWi", Framing::Chunked).await.is_err());
    }

    #[tokio::test]
    async fn length_body_stops_exactly() {
        let (out, rest) = relay(b"helloEXTRA", Framing::Length(5))
            .await
            .expect("relay");
        assert_eq!(out, b"hello");
        assert_eq!(rest, b"EXTRA");
        assert!(relay(b"hel", Framing::Length(5)).await.is_err());
    }

    #[tokio::test]
    async fn head_reading() {
        let mut src: &[u8] = b"\r\nGET / HTTP/1.1\r\nA: b\r\n\r\nbody";
        let head = read_head(&mut src, 1024, IDLE)
            .await
            .expect("ok")
            .expect("head");
        assert_eq!(head, b"GET / HTTP/1.1\r\nA: b\r\n\r\n");
        assert_eq!(src, b"body");

        let mut empty: &[u8] = b"";
        assert!(
            read_head(&mut empty, 1024, IDLE)
                .await
                .expect("ok")
                .is_none()
        );

        let mut big: &[u8] =
            b"GET / HTTP/1.1\r\nA: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\r\n\r\n";
        assert!(read_head(&mut big, 32, IDLE).await.is_err());

        let mut cut: &[u8] = b"GET / HTTP/1.1\r\nA: b";
        assert!(read_head(&mut cut, 1024, IDLE).await.is_err());
    }

    fn block_on<T>(fut: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime")
            .block_on(fut)
    }

    fn chunked(chunks: &[Vec<u8>], ext: Option<&str>, trailers: &[(String, String)]) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in chunks {
            out.extend_from_slice(format!("{:x}", chunk.len()).as_bytes());
            if let Some(ext) = ext {
                out.extend_from_slice(format!(";{ext}").as_bytes());
            }
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(chunk);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(
            b"0
",
        );
        for (name, value) in trailers {
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(500))]

        /// A well-formed chunked body is relayed byte for byte and the relay
        /// stops exactly at its end, leaving the next message untouched.
        #[test]
        fn chunked_bodies_relay_exactly(
            chunks in proptest::collection::vec(proptest::collection::vec(proptest::prelude::any::<u8>(), 1..64), 0..8),
            ext in proptest::option::of("[a-z]{1,6}=[a-z0-9]{1,6}"),
            trailers in proptest::collection::vec(("[A-Za-z]{1,8}", "[a-z0-9]{0,8}"), 0..3),
            next in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..32),
        ) {
            let body = chunked(&chunks, ext.as_deref(), &trailers);
            let mut input = body.clone();
            input.extend_from_slice(&next);
            let (out, rest) = block_on(relay(&input, Framing::Chunked)).expect("valid body");
            proptest::prop_assert_eq!(out, body);
            proptest::prop_assert_eq!(rest, next);
        }

        /// Fixed-length bodies never read past their length.
        #[test]
        fn length_bodies_relay_exactly(
            body in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..256),
            next in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..32),
        ) {
            let mut input = body.clone();
            input.extend_from_slice(&next);
            let (out, rest) = block_on(relay(&input, Framing::Length(body.len() as u64))).expect("valid body");
            proptest::prop_assert_eq!(out, body);
            proptest::prop_assert_eq!(rest, next);
        }

        /// Arbitrary bytes in a chunked body produce an error or a result,
        /// never a panic, and output never exceeds input.
        #[test]
        fn arbitrary_chunked_input_never_panics(
            input in proptest::collection::vec(
                proptest::prop_oneof![
                    proptest::prelude::Just(b'\r'),
                    proptest::prelude::Just(b'\n'),
                    proptest::prelude::Just(b'0'),
                    proptest::prelude::Just(b';'),
                    proptest::prelude::any::<u8>(),
                ],
                0..256,
            ),
        ) {
            if let Ok((out, rest)) = block_on(relay(&input, Framing::Chunked)) {
                proptest::prop_assert_eq!(out.len() + rest.len(), input.len());
            }
        }

        #[test]
        fn arbitrary_heads_never_panic(input in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)) {
            let mut src: &[u8] = &input;
            let _ = block_on(read_head(&mut src, 256, IDLE));
        }
    }
}
