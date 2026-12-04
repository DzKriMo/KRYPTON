# Fuzzing

Coverage-guided fuzz targets for the parsers that read untrusted input.
They need nightly Rust and [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz).

```sh
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz run request_head
```

| Target | What it checks |
| ------ | -------------- |
| `request_head` | Request head parsing and body framing never panic |
| `response_head` | Same for responses |
| `chunk_size` | Chunk size lines never panic and parsed sizes round-trip |
| `redact` | Redaction never touches the body and changes nothing when no header matches |
| `scope_url` | Scope evaluation never panics and an exclude rule never widens scope |

CI runs every target for a short time on each push. Longer runs are worth
doing locally after changes to `crates/http-model` or `crates/scope`.
Crashes are saved under `fuzz/artifacts/`; add a regression test for each
one before fixing it.

Property tests covering the same ground run with the normal test suite,
so most mistakes are caught without nightly.
