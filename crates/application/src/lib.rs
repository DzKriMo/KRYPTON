//! Application services.
//!
//! The CLI, the MCP server and the desktop app all go through [`Krypton`].
//! None of them talk to storage or engines directly, so a rule enforced
//! here is enforced for every client.

mod capture;
mod intercept;
mod service;

pub use intercept::InterceptMode;
pub use service::{
    AppError, Krypton, MessagePart, MessageView, Overview, Redaction, SENSITIVE_HEADERS,
};
