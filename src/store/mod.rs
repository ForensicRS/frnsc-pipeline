//! File-backed implementations of forensic-rs's growable stores, in the run's work directory
//! (forensic-rs ADR-0008: core holds the traits, the backends live downstream).
//!
//! * [`log`]: append-only files read back through forensic-rs's bounded `BlockCache`.
//! * [`provenance`]: `FileProvenanceBackend`, a run's provenance in files.

pub mod log;
pub mod provenance;
