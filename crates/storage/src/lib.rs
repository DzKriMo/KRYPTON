//! Project persistence.
//!
//! A project is a directory holding `krypton.db` (SQLite, for metadata
//! and indexes) and `blobs/` (raw message bytes, one file per blob).
//! Keeping bodies out of SQLite keeps the database small and lets large
//! captures be streamed to disk later without a schema change.

mod agent;
mod blobs;
mod callbacks;
mod findings;
mod jobs;
mod migrations;
mod plugins;
mod repeater;
mod retention;
mod rewrite;
mod roles;
mod sitemap;
mod store;

pub use findings::MergedFinding;
pub use jobs::{ResultOrder, ResultQuery};
pub use plugins::PluginRow;
pub use retention::{PruneRule, Pruned};
pub use sitemap::{MAX_PARAMS_PER_ENDPOINT, MAX_URLS_PER_ENDPOINT};
pub use store::{Store, StoreError};

/// Name of the database file inside a project directory.
pub const DB_FILE: &str = "krypton.db";
/// Name of the blob directory inside a project directory.
pub const BLOB_DIR: &str = "blobs";
