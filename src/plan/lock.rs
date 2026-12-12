//! The lock: a plan resolved against one case.

use std::collections::BTreeSet;

use forensic_rs::prelude::*;
use serde::{Deserialize, Serialize};

use super::{plan_error, sha256_of};

/// Bumped whenever a field changes meaning.
pub const LOCK_VERSION: u32 = 1;

/// Everything a run of the plan depends on, for one case. The same plan over the same evidence
/// with the same engine gives the same lock, byte for byte.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lock {
    pub lock_version: u32,
    /// The digest of the plan it resolves ([`super::model::Plan::digest`]).
    pub plan: String,
    pub engine: Engine,
    /// The ForensicArtifacts commit every definition was resolved against.
    pub kb_commit: String,
    /// Host name stamped on every record: analyst input, so it is locked, not guessed.
    pub host: String,
    /// How the evidence was acquired, as given (`image-read`, `remote-collection`, ...), or
    /// `None` for the default by input kind.
    pub acquisition: Option<String>,
    /// Every parser, analyzer and format factory the run uses, at its version.
    pub components: BTreeSet<ComponentRef>,
    /// Analyzers to run, by name.
    pub analyzers: Vec<String>,
    /// One entry per evidence source, in the order the evidence layer opens them.
    pub sources: Vec<LockedSource>,
}

/// The engine that resolved the lock and must run it: frnsc-plan's type, so a lock, a seal and
/// an approval name it the same way. `cargo_lock` pins every registry and git crate;
/// `sources` names each crate built from a local checkout by commit (see `build.rs`).
pub use frnsc_plan::statement::{Build, Engine, EngineSource, UNKNOWN_BINARY};

mod generated {
    include!(concat!(env!("OUT_DIR"), "/engine_sources.rs"));
}

/// One evidence source, resolved.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedSource {
    pub label: String,
    /// Where the source is, hop by hop from the input (no host path).
    pub locator: String,
    /// The digest of the source's `inventory.jsonl`: every entry's path, size and format.
    pub inventory: String,
    /// Backends the evidence layer builds from the source, with the files they read.
    pub backends: Vec<LockedBackend>,
    /// One task per plan task, in execution order (parser id order).
    pub tasks: Vec<LockedTask>,
}

/// A backend built from the source's files, e.g. the hive `Registry` the registry parsers read.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedBackend {
    /// What it provides and which crate builds it: `Registry (frnsc-hive)`.
    pub id: String,
    pub inputs: Vec<LockedInput>,
}

/// One plan task over one source.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedTask {
    pub parser: String,
    pub version: String,
    /// Every file its selectors located, and their companions, sorted by path.
    pub inputs: Vec<LockedInput>,
    /// Selected definitions with no file in this source: absent, or registry keys (which the
    /// parser reads through the registry backend).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved: Vec<String>,
    /// Paths a selector matched that are directories, not files: not hashed and not locked, so
    /// a locked run cannot open them. Kept here because a directory where a definition expects
    /// a file is itself worth a look.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directories: Vec<String>,
}

/// One file a task or a backend reads.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedInput {
    /// The path inside the source's filesystem.
    pub path: String,
    /// The definition that located it, as the plan named it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition: Option<String>,
    /// The group member that matched, when the definition is a group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<String>,
    /// The user it belongs to, for a per-user definition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// For a companion (a database's log, WAL or checkpoint), the input it belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub companion_of: Option<String>,
    pub size: u64,
    pub sha256: String,
}

impl Lock {
    /// Parses a lock, rejecting unknown fields and a version this build does not speak.
    pub fn from_json(text: &str) -> ForensicResult<Lock> {
        let lock: Lock =
            serde_json::from_str(text).map_err(|e| plan_error(format!("invalid lock: {e}")))?;
        if lock.lock_version != LOCK_VERSION {
            return Err(plan_error(format!(
                "lock_version {} is not supported (this build reads {LOCK_VERSION})",
                lock.lock_version
            )));
        }
        Ok(lock)
    }

    /// The lock as pretty JSON with a trailing newline. Deterministic: fixed field order,
    /// sorted sets, no map in hash order. (Canonical form for signing is ADR-0007's.)
    pub fn to_json(&self) -> String {
        let mut text = serde_json::to_string_pretty(self).expect("a lock always serializes");
        text.push('\n');
        text
    }

    /// `sha256:<hex>` of [`to_json`](Self::to_json): what a run's manifest names.
    pub fn digest(&self) -> String {
        sha256_of(self.to_json().as_bytes())
    }

    /// Every distinct input of `source`, tasks' and backends', sorted by path.
    pub fn inputs_of(source: &LockedSource) -> BTreeSet<&LockedInput> {
        source
            .backends
            .iter()
            .flat_map(|b| &b.inputs)
            .chain(source.tasks.iter().flat_map(|t| &t.inputs))
            .collect()
    }
}

/// The engine identity of this build.
pub fn this_engine() -> Engine {
    Engine {
        tool: env!("CARGO_PKG_NAME").to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        cargo_lock: sha256_of(include_bytes!("../../Cargo.lock")),
        sources: generated::ENGINE_SOURCES
            .iter()
            .map(|(name, commit, dirty)| EngineSource {
                name: (*name).to_string(),
                commit: (*commit).to_string(),
                dirty: *dirty,
            })
            .collect(),
        build: Some(Build {
            rustc: generated::ENGINE_BUILD_RUSTC.to_string(),
            target: generated::ENGINE_BUILD_TARGET.to_string(),
            profile: generated::ENGINE_BUILD_PROFILE.to_string(),
            opt_level: generated::ENGINE_BUILD_OPT_LEVEL.to_string(),
            debug_assertions: generated::ENGINE_BUILD_DEBUG_ASSERTIONS,
            features: generated::ENGINE_BUILD_FEATURES
                .iter()
                .map(|f| (*f).to_string())
                .collect(),
            rustflags: generated::ENGINE_BUILD_RUSTFLAGS.to_string(),
        }),
        binary: Some(this_binary().to_string()),
    }
}

/// `sha256:<hex>` of the running executable, read once per process; [`UNKNOWN_BINARY`] when it
/// cannot be read (such an engine runs, but its runs are not sealed).
fn this_binary() -> &'static str {
    static BINARY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    BINARY.get_or_init(|| {
        std::env::current_exe()
            .and_then(std::fs::File::open)
            .and_then(|f| super::sha256_of_reader(&mut std::io::BufReader::new(f)))
            .unwrap_or_else(|_| UNKNOWN_BINARY.to_string())
    })
}
