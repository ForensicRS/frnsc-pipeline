//! Plans and locks (forensic-rs `docs/adr/0006-plan-and-lock.md`).
//!
//! A **plan** ([`model::Plan`]) is the intent: which parsers to run, over which ForensicArtifacts
//! definitions, and which analyzers. It names no path and no evidence, so it can be reviewed,
//! proposed by an AI through its JSON Schema ([`model::Plan::schema`]), and reused across cases.
//!
//! A **lock** ([`lock::Lock`]) is that plan resolved against one piece of evidence: every file
//! each task will read, with its sha256, the inventory of every source, the component versions,
//! the knowledge-base commit and the engine's own dependency lockfile. The same plan over the
//! same evidence gives the same lock, byte for byte ([`resolve`]).
//!
//! Running a lock ([`execute`]) re-checks all of it first and refuses on any difference, then
//! runs the parsers over a view of each source that reads only the locked files
//! ([`fs::LockedFs`]), with an inventory that lists only them: what the run reads is what the lock
//! names.
//!
//! The types live here until they are stable; then they move to forensic-rs (ADR-0002).

pub mod execute;
pub mod fs;
pub mod lock;
pub mod model;
pub mod resolve;
pub mod validate;

use forensic_rs::prelude::*;

use crate::digest::Sha256;

/// `sha256:<hex>` of `bytes`.
pub(crate) fn sha256_of(bytes: &[u8]) -> String {
    let mut reader = bytes;
    sha256_of_reader(&mut reader).expect("reading a byte slice cannot fail")
}

/// `sha256:<hex>` of everything `reader` yields.
pub(crate) fn sha256_of_reader(reader: &mut impl std::io::Read) -> std::io::Result<String> {
    Ok(format!("sha256:{}", Sha256::of_reader(reader)?.to_hex()))
}

/// How a path is compared inside one source: no leading `/`, `/` separators, and folded to
/// lower case when the source's filesystem is case-insensitive.
pub(crate) fn path_key(path: &str, case: CaseSensitivity) -> String {
    let path = path.replace('\\', "/");
    let path = path.trim_start_matches('/');
    match case {
        CaseSensitivity::Insensitive => path.to_lowercase(),
        _ => path.to_string(),
    }
}

/// A plan or lock error: what is wrong, for a person to fix.
pub(crate) fn plan_error(message: impl Into<String>) -> ForensicError {
    ForensicError::other("plan", message.into())
}
