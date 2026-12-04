# HTTP/2 relay spike

A throwaway experiment that answers one question before HTTP/2 goes into
the proxy: can KRYPTON relay HTTP/2 stream by stream with the `h2` crate
and record each stream as an exchange, and what would that record hold?

The conclusions are in
[ADR 0004](../../docs/decisions/0004-http2-support.md). This program is
kept so the experiment can be rerun when `h2` or the design changes.

## Running it

```sh
cd spikes/http2
cargo run
```

It starts an origin, a recording relay and a client in one process, over
cleartext HTTP/2 with prior knowledge. TLS and ALPN are left out because
the proxy already handles them.

## What it exercised

| Case | Result |
| ---- | ------ |
| Three concurrent streams on one connection | All relayed, one upstream stream per client stream |
| 256 KiB upload | Relayed as 18 DATA frames; flow control released only as data moved on |
| Response trailers (`grpc-status: 0`) | Relayed and recorded |
| Repeated `cookie` header | Both values kept, in order |
| Per-stream record | Method, URI, headers, body size, DATA frame count, trailers, status, timing |

## What it showed `h2` does not give us

- Header names arrive lowercased (HTTP/2 requires it, so this is fine).
- The HPACK encoding of headers and the exact frame boundaries are not
  visible as bytes. A record can describe the frames but not reproduce
  them byte for byte.
- `http::HeaderMap` keeps values of the same header together, so the
  original interleaving of different header names is lost.
- SETTINGS, PRIORITY, PING and padding are handled inside `h2` and not
  surfaced.
- `h2` will not send malformed frames, so it cannot be used to craft
  protocol-level test cases.
