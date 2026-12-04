//! Reading and transforming message content: structured views of HTTP
//! messages for the Inspector, JWT decoding, and encodings.
//!
//! Plain functions over text and bytes. Nothing here touches the network
//! or storage.

pub mod inspect;
pub mod jsondiff;
pub mod jwt;
pub mod transform;
pub mod urlenc;

pub use inspect::{Edit, EditError, Inspection, ParamLocation, apply, fix_length, inspect};
pub use jsondiff::{JsonChange, JsonDifference, JsonOptions};
pub use jwt::Jwt;
pub use transform::{Direction, Step, StepResult, Transform};
