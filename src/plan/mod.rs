//! Plans and locks (forensic-rs `docs/adr/0006-plan-and-lock.md`).
//!
//! A **plan** ([`model::Plan`]) is the intent: which parsers to run, over which ForensicArtifacts
//! definitions, and which analyzers. It names no path and no evidence, so it can be reviewed,
//! proposed by an AI through its JSON Schema ([`model::Plan::schema`]), and reused across cases.
//!
//! A **lock** is that plan resolved against one piece of evidence: every file each task will
//! read, with its sha256 (forensic-rs ADR-0006).
//!
//! The types live here until they are stable; then they move to forensic-rs (ADR-0002).

pub mod model;
pub mod validate;

use forensic_rs::prelude::*;

use crate::digest::Sha256;

/// `sha256:<hex>` of `bytes`.
pub(crate) fn sha256_of(bytes: &[u8]) -> String {
    let mut reader = bytes;
    let address = Sha256::of_reader(&mut reader).expect("reading a byte slice cannot fail");
    format!("sha256:{}", address.to_hex())
}

/// A plan or lock error: what is wrong, for a person to fix.
pub(crate) fn plan_error(message: impl Into<String>) -> ForensicError {
    ForensicError::other("plan", message.into())
}
