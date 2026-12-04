//! HTTP/1.x message model.
//!
//! KRYPTON keeps the bytes it captured. Parsed heads exist to make
//! decisions (where does the body end, which headers are sensitive), not
//! to rebuild messages. Anything that rewrites a message must say so
//! explicitly, because parsing and reserializing is never assumed to be
//! lossless.

mod edit;
mod framing;
mod head;
mod line_endings;
mod redact;

pub use edit::{fix_content_length, is_websocket_upgrade, remove_header};
pub use framing::{ChunkError, Framing, FramingError, parse_chunk_size};
pub use head::{
    HeadError, Header, MAX_HEADERS, RequestHead, ResponseHead, Version, find_head_end,
    parse_request_head, parse_response_head,
};
pub use line_endings::crlf_head;
pub use redact::{REDACTED, redact_headers};
