//! Reading and transforming message content: structured views of HTTP
//! messages for the Inspector, JWT decoding, and encodings.
//!
//! Plain functions over text and bytes. Nothing here touches the network
//! or storage.

pub mod inspect;
pub mod jwt;
pub mod urlenc;

pub use inspect::{Edit, EditError, Inspection, ParamLocation, apply, fix_length, inspect};
pub use jwt::Jwt;
