//! WebSocket connections after a `101 Switching Protocols` upgrade, as
//! decided in `docs/decisions/0006-websockets.md`.
//!
//! Frames are read in both directions and their bytes written on exactly
//! as received. Parsing only feeds the record: fragments are joined into
//! messages, client payloads are unmasked, and each finished message goes
//! to the capture sink. While a connection is open, a person can send a
//! message to the server through the [`WebSocketRegistry`]; it is written
//! between two of the client's frames, never inside one.

use std::collections::HashMap;
use std::io::{Error, ErrorKind, Result};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};
use tracing::debug;
use uuid::Uuid;

use crate::Context;
use crate::capture::{CapturedWsMessage, WsDirection};
use crate::hold::{HeldKind, Released};

/// Largest message payload kept in the record. Longer messages are still
/// relayed in full.
pub const MAX_RECORDED_PAYLOAD: usize = 1024 * 1024;

pub const OPCODE_CONTINUATION: u8 = 0;
pub const OPCODE_TEXT: u8 = 1;
pub const OPCODE_BINARY: u8 = 2;

/// Largest message that is held for editing. Longer ones are relayed as
/// they arrive.
pub const MAX_HELD_MESSAGE: usize = 1024 * 1024;

/// How long a frame may stall half way through before the connection is
/// dropped. Waiting between frames is not limited: idle WebSockets are
/// normal.
const MID_FRAME_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FrameHead {
    fin: bool,
    rsv1: bool,
    opcode: u8,
    mask: Option<[u8; 4]>,
    len: u64,
}

fn invalid(message: &str) -> Error {
    Error::new(ErrorKind::InvalidData, message.to_string())
}

/// Reads one frame header and returns it with its raw bytes. `Ok(None)`
/// means the peer closed cleanly between frames.
async fn read_frame_head<R: AsyncRead + Unpin>(
    src: &mut R,
) -> Result<Option<(FrameHead, Vec<u8>)>> {
    let mut first = [0u8; 2];
    if src.read(&mut first[..1]).await? == 0 {
        return Ok(None);
    }
    src.read_exact(&mut first[1..]).await?;
    let mut raw = first.to_vec();
    let len = match first[1] & 0x7f {
        126 => {
            let mut b = [0u8; 2];
            src.read_exact(&mut b).await?;
            raw.extend_from_slice(&b);
            u64::from(u16::from_be_bytes(b))
        }
        127 => {
            let mut b = [0u8; 8];
            src.read_exact(&mut b).await?;
            raw.extend_from_slice(&b);
            let len = u64::from_be_bytes(b);
            if len >> 63 != 0 {
                return Err(invalid("frame length has its top bit set"));
            }
            len
        }
        n => u64::from(n),
    };
    let mask = if first[1] & 0x80 != 0 {
        let mut m = [0u8; 4];
        src.read_exact(&mut m).await?;
        raw.extend_from_slice(&m);
        Some(m)
    } else {
        None
    };
    Ok(Some((
        FrameHead {
            fin: first[0] & 0x80 != 0,
            rsv1: first[0] & 0x40 != 0,
            opcode: first[0] & 0x0f,
            mask,
            len,
        },
        raw,
    )))
}

/// Builds a single unfragmented frame.
pub(crate) fn encode_frame(opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | (opcode & 0x0f));
    let mask_bit = if mask.is_some() { 0x80 } else { 0 };
    match payload.len() {
        n if n < 126 => out.push(mask_bit | n as u8),
        n if n <= usize::from(u16::MAX) => {
            out.push(mask_bit | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(mask_bit | 127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    match mask {
        Some(m) => {
            out.extend_from_slice(&m);
            out.extend(payload.iter().enumerate().map(|(i, b)| b ^ m[i % 4]));
        }
        None => out.extend_from_slice(payload),
    }
    out
}

/// Joins fragments into messages for the record.
struct Assembler {
    exchange: Uuid,
    direction: WsDirection,
    seq: Arc<AtomicU64>,
    partial: Option<Partial>,
}

struct Partial {
    opcode: u8,
    payload: Vec<u8>,
    size: u64,
    compressed: bool,
}

impl Assembler {
    fn message(
        &self,
        opcode: u8,
        payload: Vec<u8>,
        size: u64,
        compressed: bool,
        injected: bool,
    ) -> CapturedWsMessage {
        CapturedWsMessage {
            exchange: self.exchange,
            seq: self.seq.fetch_add(1, Ordering::SeqCst),
            direction: self.direction,
            opcode,
            truncated: size > payload.len() as u64,
            payload,
            size,
            compressed,
            injected,
            at: OffsetDateTime::now_utc(),
        }
    }

    /// Feeds one frame; returns a finished message if this frame ended one.
    fn frame(&mut self, head: FrameHead, payload: Vec<u8>) -> Option<CapturedWsMessage> {
        if head.opcode >= 8 {
            // Control frames are never fragmented and may arrive between
            // the fragments of a data message.
            return Some(self.message(head.opcode, payload, head.len, false, false));
        }
        let partial = match (head.opcode, self.partial.take()) {
            (OPCODE_CONTINUATION, Some(mut partial)) => {
                let room = MAX_RECORDED_PAYLOAD.saturating_sub(partial.payload.len());
                partial
                    .payload
                    .extend_from_slice(&payload[..payload.len().min(room)]);
                partial.size += head.len;
                partial
            }
            (OPCODE_CONTINUATION, None) => {
                debug!("continuation frame with no message in progress");
                return None;
            }
            (opcode, _) => Partial {
                opcode,
                payload,
                size: head.len,
                compressed: head.rsv1,
            },
        };
        if head.fin {
            Some(self.message(
                partial.opcode,
                partial.payload,
                partial.size,
                partial.compressed,
                false,
            ))
        } else {
            self.partial = Some(partial);
            None
        }
    }
}

/// Copies one frame's payload from `src` to `dst` unchanged and returns the
/// unmasked start of it, up to the record limit.
async fn relay_payload<R, W>(src: &mut R, dst: &mut W, head: &FrameHead) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut remaining = head.len;
    let mut offset = 0usize;
    let mut kept = Vec::new();
    let mut buf = vec![0u8; 16 * 1024];
    while remaining > 0 {
        let want = buf
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        let n = tokio::time::timeout(MID_FRAME_TIMEOUT, src.read(&mut buf[..want]))
            .await
            .map_err(|_| Error::new(ErrorKind::TimedOut, "frame stalled"))??;
        if n == 0 {
            return Err(Error::new(
                ErrorKind::UnexpectedEof,
                "connection closed mid-frame",
            ));
        }
        dst.write_all(&buf[..n]).await?;
        let room = MAX_RECORDED_PAYLOAD.saturating_sub(kept.len()).min(n);
        for (i, &b) in buf[..room].iter().enumerate() {
            let m = head.mask.map_or(0, |m| m[(offset + i) % 4]);
            kept.push(b ^ m);
        }
        offset += n;
        remaining -= n as u64;
    }
    Ok(kept)
}

/// Reads one frame's payload without relaying it: the raw bytes as
/// received, and unmasked.
async fn read_payload<R: AsyncRead + Unpin>(
    src: &mut R,
    head: &FrameHead,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let len = usize::try_from(head.len).map_err(|_| invalid("frame too long"))?;
    let mut raw = vec![0u8; len];
    tokio::time::timeout(MID_FRAME_TIMEOUT, src.read_exact(&mut raw))
        .await
        .map_err(|_| Error::new(ErrorKind::TimedOut, "frame stalled"))??;
    let plain = match head.mask {
        Some(m) => raw.iter().enumerate().map(|(i, b)| b ^ m[i % 4]).collect(),
        None => raw.clone(),
    };
    Ok((raw, plain))
}

/// A data message being read whole so it can be held.
struct Gathering {
    opcode: u8,
    /// Every frame as received, to send on unchanged.
    raw: Vec<u8>,
    payload: Vec<u8>,
}

/// One direction of a connection: what it records, and whether it holds.
struct Direction<'a> {
    assembler: Assembler,
    context: &'a Context,
    url: &'a str,
    kind: HeldKind,
    gathering: Option<Gathering>,
}

impl Direction<'_> {
    fn holding(&self) -> bool {
        self.context
            .holds
            .as_ref()
            .is_some_and(|h| h.wants_websocket(self.url))
    }

    /// Relays one frame whose head has been read. Data messages are held
    /// whole when the hold rules pick the connection; control frames,
    /// compressed messages and very long ones pass straight through.
    async fn frame<R, W>(
        &mut self,
        src: &mut R,
        dst: &mut W,
        head: FrameHead,
        raw_head: Vec<u8>,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let data = head.opcode < 8;
        let gathered = self.gathering.as_ref().map_or(0, |g| g.payload.len());
        let fits =
            usize::try_from(head.len).is_ok_and(|n| gathered.saturating_add(n) <= MAX_HELD_MESSAGE);
        let starts = data && head.opcode != OPCODE_CONTINUATION;
        let continues = data && head.opcode == OPCODE_CONTINUATION && self.gathering.is_some();
        if ((starts && !head.rsv1 && self.holding()) || continues) && fits {
            let (raw, plain) = read_payload(src, &head).await?;
            let gathering = self.gathering.get_or_insert_with(|| Gathering {
                opcode: head.opcode,
                raw: Vec::new(),
                payload: Vec::new(),
            });
            gathering.raw.extend_from_slice(&raw_head);
            gathering.raw.extend_from_slice(&raw);
            gathering.payload.extend_from_slice(&plain);
            if head.fin {
                if let Some(message) = self.gathering.take() {
                    self.release(dst, message).await?;
                }
            }
            return Ok(());
        }
        if let Some(message) = self.gathering.take() {
            // Too long to hold after all: send what was gathered unchanged
            // and carry on as usual.
            dst.write_all(&message.raw).await?;
            let size = message.payload.len() as u64;
            record(
                self.context,
                self.assembler
                    .message(message.opcode, message.payload, size, false, false),
            )
            .await;
        }
        dst.write_all(&raw_head).await?;
        let payload = relay_payload(src, dst, &head).await?;
        dst.flush().await?;
        if let Some(message) = self.assembler.frame(head, payload) {
            record(self.context, message).await;
        }
        Ok(())
    }

    /// Holds a whole message and sends on what the person decides.
    async fn release<W: AsyncWrite + Unpin>(
        &mut self,
        dst: &mut W,
        message: Gathering,
    ) -> Result<()> {
        let Some(holds) = self.context.holds.clone() else {
            dst.write_all(&message.raw).await?;
            return dst.flush().await;
        };
        let decided = holds
            .hold_websocket(self.kind, self.url, message.payload.clone())
            .await;
        let sent = match decided {
            Released::Forward(bytes) if bytes == message.payload => {
                dst.write_all(&message.raw).await?;
                bytes
            }
            Released::Forward(bytes) => {
                // Client frames must be masked; server frames must not.
                let mask = (self.kind == HeldKind::WebSocketToServer).then(|| {
                    Uuid::new_v4().as_bytes()[..4]
                        .try_into()
                        .unwrap_or([0x5a; 4])
                });
                dst.write_all(&encode_frame(message.opcode, &bytes, mask))
                    .await?;
                bytes
            }
            Released::Dropped | Released::TimedOut => {
                debug!(url = self.url, "held WebSocket message not sent");
                return Ok(());
            }
        };
        dst.flush().await?;
        let size = sent.len() as u64;
        let mut payload = sent;
        payload.truncate(MAX_RECORDED_PAYLOAD);
        record(
            self.context,
            self.assembler
                .message(message.opcode, payload, size, false, false),
        )
        .await;
        Ok(())
    }
}

/// A message a person wants sent to the server.
struct Outgoing {
    opcode: u8,
    payload: Vec<u8>,
    sent: oneshot::Sender<Result<()>>,
}

/// Live WebSocket connections that can take a message from a person.
/// Shared between the proxy and whoever sends.
#[derive(Clone, Default)]
pub struct WebSocketRegistry {
    open: Arc<Mutex<HashMap<Uuid, mpsc::Sender<Outgoing>>>>,
}

/// Removes a connection from the registry when it closes.
struct Registration {
    registry: WebSocketRegistry,
    id: Uuid,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.registry.map().remove(&self.id);
    }
}

impl WebSocketRegistry {
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, mpsc::Sender<Outgoing>>> {
        self.open.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn register(&self, id: Uuid, sender: mpsc::Sender<Outgoing>) -> Registration {
        self.map().insert(id, sender);
        Registration {
            registry: self.clone(),
            id,
        }
    }

    /// Whether the connection opened by exchange `id` is still open.
    pub fn is_open(&self, id: Uuid) -> bool {
        self.map().contains_key(&id)
    }

    /// Sends a text (`binary` false) or binary message to the server on
    /// the connection opened by exchange `id`, and waits until it is
    /// written.
    pub async fn send(
        &self,
        id: Uuid,
        payload: Vec<u8>,
        binary: bool,
    ) -> std::result::Result<(), String> {
        let sender = self
            .map()
            .get(&id)
            .cloned()
            .ok_or_else(|| "that WebSocket connection is no longer open".to_string())?;
        let (sent, written) = oneshot::channel();
        let opcode = if binary { OPCODE_BINARY } else { OPCODE_TEXT };
        sender
            .send(Outgoing {
                opcode,
                payload,
                sent,
            })
            .await
            .map_err(|_| "the WebSocket connection closed".to_string())?;
        written
            .await
            .map_err(|_| "the WebSocket connection closed".to_string())?
            .map_err(|e| format!("sending the message failed: {e}"))
    }
}

/// Hands a message to the sink on a blocking thread.
async fn record(context: &Context, message: CapturedWsMessage) {
    let sink = Arc::clone(&context.sink);
    if let Err(e) = tokio::task::spawn_blocking(move || sink.record_ws(message)).await {
        tracing::error!("capture sink failed: {e}");
    }
}

/// Relays a WebSocket connection until either side closes, recording every
/// message. `exchange` is the id of the handshake exchange.
pub(crate) async fn relay<C, U>(
    client: C,
    upstream: U,
    exchange: Uuid,
    url: &str,
    context: &Context,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (outgoing, incoming) = mpsc::channel(16);
    let _registration = context.websockets.register(exchange, outgoing);
    let seq = Arc::new(AtomicU64::new(0));
    let (client_read, client_write) = tokio::io::split(client);
    let (upstream_read, upstream_write) = tokio::io::split(upstream);

    let to_server = client_to_server(
        BufReader::new(client_read),
        upstream_write,
        incoming,
        Direction {
            assembler: Assembler {
                exchange,
                direction: WsDirection::ClientToServer,
                seq: Arc::clone(&seq),
                partial: None,
            },
            context,
            url,
            kind: HeldKind::WebSocketToServer,
            gathering: None,
        },
    );
    let to_client = server_to_client(
        upstream_read,
        client_write,
        Direction {
            assembler: Assembler {
                exchange,
                direction: WsDirection::ServerToClient,
                seq,
                partial: None,
            },
            context,
            url,
            kind: HeldKind::WebSocketToClient,
            gathering: None,
        },
    );
    // When one direction ends, the connection is over.
    tokio::select! {
        result = to_server => if let Err(e) = result { debug!("WebSocket client side ended: {e}") },
        result = to_client => if let Err(e) = result { debug!("WebSocket server side ended: {e}") },
    }
}

async fn client_to_server<R, W>(
    mut src: BufReader<R>,
    mut dst: W,
    mut incoming: mpsc::Receiver<Outgoing>,
    mut direction: Direction<'_>,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        tokio::select! {
            ready = async { src.fill_buf().await.map(|b| b.is_empty()) } => {
                if ready? {
                    return Ok(());
                }
                // Data has arrived, so read a whole frame before looking at
                // anything a person wants to send.
                let Some((head, raw)) = read_frame_head(&mut src).await? else {
                    return Ok(());
                };
                direction.frame(&mut src, &mut dst, head, raw).await?;
            }
            Some(out) = incoming.recv() => {
                let mask: [u8; 4] = Uuid::new_v4().as_bytes()[..4]
                    .try_into()
                    .unwrap_or([0x5a; 4]);
                let frame = encode_frame(out.opcode, &out.payload, Some(mask));
                let written = async {
                    dst.write_all(&frame).await?;
                    dst.flush().await
                }
                .await;
                let ok = written.is_ok();
                let _ = out.sent.send(written);
                if ok {
                    let size = out.payload.len() as u64;
                    let mut payload = out.payload;
                    payload.truncate(MAX_RECORDED_PAYLOAD);
                    let message = direction.assembler.message(out.opcode, payload, size, false, true);
                    record(direction.context, message).await;
                }
            }
        }
    }
}

async fn server_to_client<R, W>(mut src: R, mut dst: W, mut direction: Direction<'_>) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    while let Some((head, raw)) = read_frame_head(&mut src).await? {
        direction.frame(&mut src, &mut dst, head, raw).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assembler() -> Assembler {
        Assembler {
            exchange: Uuid::nil(),
            direction: WsDirection::ClientToServer,
            seq: Arc::new(AtomicU64::new(0)),
            partial: None,
        }
    }

    async fn relay_one(frame: &[u8]) -> (FrameHead, Vec<u8>, Vec<u8>) {
        let mut src = frame;
        let (head, raw) = read_frame_head(&mut src)
            .await
            .expect("read")
            .expect("frame");
        let mut out = raw.clone();
        let payload = relay_payload(&mut src, &mut out, &head)
            .await
            .expect("relay");
        (head, payload, out)
    }

    #[tokio::test]
    async fn frames_round_trip_and_relay_byte_for_byte() {
        for len in [0usize, 5, 125, 126, 1000, 70_000] {
            let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            for mask in [None, Some([1, 2, 3, 4])] {
                let frame = encode_frame(OPCODE_BINARY, &payload, mask);
                let (head, kept, relayed) = relay_one(&frame).await;
                assert_eq!(relayed, frame, "relay must not change bytes");
                assert_eq!(head.len as usize, len);
                assert!(head.fin);
                assert_eq!(kept, payload, "recorded payload is unmasked");
            }
        }
    }

    #[tokio::test]
    async fn bad_lengths_and_truncation_are_errors() {
        let mut huge: &[u8] = &[0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 0];
        assert!(read_frame_head(&mut huge).await.is_err());
        let cut = encode_frame(OPCODE_TEXT, b"hello", None);
        let mut src = &cut[..4];
        let (head, _) = read_frame_head(&mut src)
            .await
            .expect("read")
            .expect("frame");
        let mut sink = Vec::new();
        assert!(relay_payload(&mut src, &mut sink, &head).await.is_err());
        let mut empty: &[u8] = &[];
        assert!(read_frame_head(&mut empty).await.expect("read").is_none());
    }

    #[test]
    fn fragments_join_and_control_frames_pass_between_them() {
        let mut a = assembler();
        let head = |fin, opcode, len| FrameHead {
            fin,
            rsv1: false,
            opcode,
            mask: None,
            len,
        };
        assert!(
            a.frame(head(false, OPCODE_TEXT, 3), b"hel".to_vec())
                .is_none()
        );
        let ping = a.frame(head(true, 9, 1), b"p".to_vec()).expect("ping");
        assert_eq!((ping.opcode, ping.seq), (9, 0));
        let message = a
            .frame(head(true, OPCODE_CONTINUATION, 2), b"lo".to_vec())
            .expect("message");
        assert_eq!(message.opcode, OPCODE_TEXT);
        assert_eq!(message.payload, b"hello");
        assert_eq!(
            (message.size, message.seq, message.truncated),
            (5, 1, false)
        );
    }
}
