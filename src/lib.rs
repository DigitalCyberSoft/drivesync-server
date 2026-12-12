//! drivesync's own server (DESIGN.md section 4.8), for those who want "the
//! protocol but not the company": the part of Drive API v3 that drivesync
//! sends, with Drive's rules, checked against Google by Q24's conformance.

pub mod auth;
pub mod drive;
pub mod http;
pub mod query;
pub mod share;
pub mod tls;
/// The client's RFC 3339 conversions: a copy of drivesync's
/// `crates/drive-api/src/time.rs`, so the server does not depend on the
/// desktop client library. The two files must stay alike.
mod time;

pub use drive::{Drive, DriveError};

impl std::fmt::Display for DriveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({}): {}", self.status, self.reason, self.message)
    }
}

impl std::error::Error for DriveError {}
