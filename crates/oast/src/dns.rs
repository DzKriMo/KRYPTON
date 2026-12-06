//! The DNS side: records any question whose name holds an id, and answers
//! it. For this to hear anything, the callback domain's NS record must
//! point at the host this runs on.

use std::net::Ipv4Addr;
use std::sync::Arc;

use tokio::net::UdpSocket;
use tracing::debug;

use crate::{Kind, Log};

const TYPE_A: u16 = 1;
const CLASS_IN: u16 = 1;

/// A parsed question: the name, its type, and where the question ends in
/// the packet.
#[derive(Debug, PartialEq, Eq)]
struct Question {
    name: String,
    kind: u16,
    end: usize,
}

/// Answers questions until the socket fails. A questions get `answer` if
/// one is given; everything else gets an empty, successful reply.
pub async fn serve_dns(socket: UdpSocket, log: Arc<Log>, answer: Option<Ipv4Addr>) {
    let mut buf = [0u8; 1500];
    loop {
        let Ok((n, remote)) = socket.recv_from(&mut buf).await else {
            continue;
        };
        let packet = &buf[..n];
        let Some(question) = parse(packet) else {
            continue;
        };
        let detail = format!("{} {}", type_name(question.kind), question.name);
        log.record(Kind::Dns, &remote.to_string(), &question.name, &detail);
        let reply = reply(packet, &question, answer);
        if let Err(e) = socket.send_to(&reply, remote).await {
            debug!(%remote, "DNS reply: {e}");
        }
    }
}

fn type_name(kind: u16) -> String {
    match kind {
        1 => "A".into(),
        28 => "AAAA".into(),
        5 => "CNAME".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        other => format!("TYPE{other}"),
    }
}

/// Reads the first question of a query. Names in queries are not
/// compressed, so pointers are refused.
fn parse(packet: &[u8]) -> Option<Question> {
    if packet.len() < 12 {
        return None;
    }
    let is_query = packet[2] & 0x80 == 0;
    let questions = u16::from_be_bytes([packet[4], packet[5]]);
    if !is_query || questions == 0 {
        return None;
    }
    let mut at = 12;
    let mut labels = Vec::new();
    loop {
        let len = usize::from(*packet.get(at)?);
        at += 1;
        if len == 0 {
            break;
        }
        if len > 63 || labels.len() > 127 {
            return None;
        }
        let label = packet.get(at..at + len)?;
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        at += len;
    }
    let fixed = packet.get(at..at + 4)?;
    Some(Question {
        name: labels.join("."),
        kind: u16::from_be_bytes([fixed[0], fixed[1]]),
        end: at + 4,
    })
}

/// A reply that repeats the question and, for an A question, answers it.
fn reply(query: &[u8], question: &Question, answer: Option<Ipv4Addr>) -> Vec<u8> {
    let answers = u16::from(question.kind == TYPE_A && answer.is_some());
    let mut out = Vec::with_capacity(question.end + 16);
    out.extend_from_slice(&query[..2]);
    // Response, authoritative, keep the recursion-desired bit, no error.
    out.push(0x84 | (query[2] & 0x01));
    out.push(0x00);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&answers.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&query[12..question.end]);
    if let (1, Some(ip)) = (answers, answer) {
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&TYPE_A.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip.octets());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::new_id;

    fn query(name: &str, kind: u16) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            out.push(u8::try_from(label.len()).expect("short"));
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out
    }

    #[test]
    fn questions_parse_and_get_answers() {
        let packet = query("KR1.Oast.Example.com", TYPE_A);
        let question = parse(&packet).expect("question");
        assert_eq!(question.name, "kr1.oast.example.com");
        assert_eq!(question.kind, TYPE_A);
        assert_eq!(question.end, packet.len());

        let out = reply(&packet, &question, Some(Ipv4Addr::new(10, 1, 2, 3)));
        assert_eq!(&out[..2], &[0x12, 0x34]);
        assert_eq!(out[2] & 0x80, 0x80, "a response");
        assert_eq!(u16::from_be_bytes([out[6], out[7]]), 1, "one answer");
        assert_eq!(&out[out.len() - 4..], &[10, 1, 2, 3]);

        let aaaa = query("kr1.oast.example.com", 28);
        let out = reply(
            &aaaa,
            &parse(&aaaa).expect("question"),
            Some(Ipv4Addr::LOCALHOST),
        );
        assert_eq!(u16::from_be_bytes([out[6], out[7]]), 0, "no answer");
    }

    #[test]
    fn bad_packets_are_ignored() {
        assert!(parse(&[0; 5]).is_none());
        let mut response = query("a.b", TYPE_A);
        response[2] |= 0x80;
        assert!(parse(&response).is_none());
        let mut cut = query("abc.example", TYPE_A);
        cut.truncate(16);
        assert!(parse(&cut).is_none());
    }

    #[tokio::test]
    async fn lookups_are_recorded() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let addr = socket.local_addr().expect("addr");
        let log = Arc::new(Log::new());
        tokio::spawn(serve_dns(socket, Arc::clone(&log), None));

        let id = new_id();
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        client
            .send_to(&query(&format!("{id}.oast.test"), TYPE_A), addr)
            .await
            .expect("send");
        let mut buf = [0u8; 512];
        client.recv_from(&mut buf).await.expect("reply");
        let seen = log.since(0, 10);
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].id, id);
        assert_eq!(seen[0].kind, Kind::Dns);
        assert!(seen[0].detail.starts_with("A "));
    }
}
