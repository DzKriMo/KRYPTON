# Writing a plugin

A plugin adds passive checks: it reads each in-scope exchange as it is
captured and reports what it sees. It is a WebAssembly module that can
import nothing, so it cannot reach files, the network or anything but
its input. See ADR 0026 for why it works this way.

## The folder

```
my-plugin/
  plugin.toml
  plugin.wasm
```

```toml
id = "debug-headers"            # lowercase letters, digits, hyphens
name = "Debug headers"
version = "0.1.0"
description = "Finds response headers that show debug tooling is on."
author = "You"
license = "Apache-2.0"
api = 1                         # the plugin interface version
kind = "passive-check"
permissions = ["response-head"] # what it needs to see, no more

[limits]
fuel = 5000000                  # per exchange, at most 500000000
memory_mb = 4                   # at most 64
```

| Permission | What the plugin gets |
| ---------- | -------------------- |
| `request-head` | The request line and headers |
| `request-body` | The request body, up to 256 KiB |
| `response-head` | The status line and response headers |
| `response-body` | The response body, up to 256 KiB |
| `credentials` | Cookie, Authorization and similar header values unredacted |

Every plugin gets the URL, method and status.

## The interface

The module exports:

- `memory`
- `alloc(len: i32) -> i32`: returns where the host may write `len`
  bytes.
- `check(ptr: i32, len: i32) -> i64`: reads the input at `ptr`, and
  returns `(answer_ptr << 32) | answer_len`.

The input is JSON:

```json
{
  "url": "https://shop.example/cart",
  "method": "GET",
  "status": 200,
  "response_head": "HTTP/1.1 200 OK\r\nX-Debug-Token: 1a2b3c\r\n..."
}
```

Fields not granted are left out. The answer is a JSON list, at most 20
items:

```json
[{
  "id": "debug-tooling",
  "title": "Debug tooling exposed: Symfony's web profiler",
  "severity": "medium",
  "confidence": "firm",
  "scope": "host",
  "detail": "x-debug-token",
  "description": "A response header shows that debug tooling is on.",
  "remediation": "Turn debug tooling off in production.",
  "evidence": "x-debug-token: 1a2b3c"
}]
```

`severity` is `info`, `low`, `medium`, `high` or `critical`;
`confidence` is `tentative`, `firm` or `certain`. `scope` is `host` for
an issue with the whole host, or left out for one with this method and
path. Sightings with the same `id`, place and `detail` merge into one
finding.

## In Rust

`examples/plugins/debug-headers` is a complete plugin:

```sh
cd examples/plugins/debug-headers
rustup target add wasm32-unknown-unknown
cargo build --release --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/debug_headers.wasm plugin.wasm
```

## Installing

```sh
krypton plugins inspect examples/plugins/debug-headers
krypton plugins install examples/plugins/debug-headers --grant response-head
krypton plugins list
```

`--grant` must list exactly what the plugin asks for. The Dashboard does
the same: **Check** shows the plugin and its permissions, **Grant and
install** installs it. The module is copied into the project and its
hash recorded; if the copy changes, it stops running until it is
installed again.
