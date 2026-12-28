//! `manifest.json`: what produced a run's output, and the hash of every file it wrote.
//!
//! Two runs reproduce each other when their manifests are byte-identical: the same components
//! at the same versions, the same ForensicArtifacts commit, and the same sha256 for every
//! output file. The manifest is the first piece of a lock (forensic-rs
//! `docs/adr/0006-plan-and-lock.md`); signing it is the engine's job, not this crate's.
//!
//! It is written last and does not list itself. Paths are relative to the output directory,
//! with `/` separators on every platform, so the manifest names no host path.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Write};
use std::path::Path;

use forensic_rs::prelude::*;
use serde::Serialize;

use crate::catalog::{Catalog, Component};
use crate::digest::Sha256;
use crate::run::Losses;

/// The manifest's own file name inside the output directory.
pub const MANIFEST_FILE: &str = "manifest.json";

/// Bumped whenever a field changes meaning or a manifest of the same run changes its bytes, so a
/// verifier can tell two formats apart. 2: `losses` and `max_registry_keys`.
pub const MANIFEST_VERSION: u32 = 2;

#[derive(Debug, Serialize, PartialEq)]
pub struct RunManifest {
    pub manifest_version: u32,
    pub tool: &'static str,
    pub tool_version: &'static str,
    /// The ForensicArtifacts commit every source resolved its definitions against.
    pub kb_commit: &'static str,
    pub mode: &'static str,
    /// `false` for a parallel run: it writes records in worker completion order, so its output
    /// hashes are not a function of the evidence alone (forensic-rs
    /// `docs/adr/0005-determinism-contract.md`). Only a reproducible manifest can back a
    /// sealed result.
    pub reproducible: bool,
    /// For a locked run: the digest of the plan it ran (forensic-rs ADR-0006).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
    /// For a locked run: the sha256 of the lock file it ran.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock: Option<String>,
    /// For a locked run gated on an approval (forensic-rs ADR-0009): the sha256 of the approval
    /// file. Absent otherwise, so ungated runs keep their bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval: Option<String>,
    /// Every parser, analyzer, sink and format factory that took part, with its version.
    pub components: BTreeSet<ComponentRef>,
    /// Trait backends the evidence layer builds sources from (e.g. the hive `Registry`). They
    /// shape output but have no versioned identity of their own yet; the crate names them.
    pub backends: Vec<BackendRef>,
    /// The registry collector's cap, when a run changed it: it shapes the output.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_registry_keys: Option<usize>,
    /// Set when the run carved deleted keys and values into `recovered.jsonl`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub recover_deleted: bool,
    /// The replay budget of SRUM and UAL databases, when a run changed it: it shapes the output.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replay_budget_mib: Option<u32>,
    /// What the run skipped, lost or left unread (see [`Losses`]).
    pub losses: Losses,
    /// Every file written under the output directory, by relative path: `sha256:<hex>`.
    pub outputs: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct BackendRef {
    #[serde(rename = "crate")]
    pub crate_name: &'static str,
    pub provides: &'static str,
}

impl RunManifest {
    /// Builds the manifest for a run whose output is complete under `out_dir`.
    pub fn build(
        out_dir: &Path,
        catalog: &Catalog,
        mode: &'static str,
        components: BTreeSet<ComponentRef>,
    ) -> ForensicResult<Self> {
        let mut backends: Vec<BackendRef> = catalog
            .entries()
            .iter()
            .filter_map(|e| match e.component {
                Component::Backend { provides, .. } => Some(BackendRef {
                    crate_name: e.crate_name,
                    provides,
                }),
                _ => None,
            })
            .collect();
        backends.sort();
        Ok(Self {
            manifest_version: MANIFEST_VERSION,
            tool: env!("CARGO_PKG_NAME"),
            tool_version: env!("CARGO_PKG_VERSION"),
            kb_commit: frnsc_artifacts::KB_COMMIT,
            mode,
            reproducible: mode == "serial",
            plan: None,
            lock: None,
            approval: None,
            components,
            backends,
            losses: Losses::default(),
            max_registry_keys: catalog.max_registry_keys(),
            recover_deleted: catalog.recover_deleted(),
            replay_budget_mib: catalog.replay_budget_mib(),
            outputs: hash_outputs(out_dir)?,
        })
    }

    pub fn with_losses(mut self, losses: Losses) -> Self {
        self.losses = losses;
        self
    }

    /// Names the plan and lock a locked run ran, and the approval it was gated on, if any.
    pub fn with_lock(mut self, plan: String, lock: String, approval: Option<String>) -> Self {
        self.plan = Some(plan);
        self.lock = Some(lock);
        self.approval = approval;
        self
    }

    /// Writes the manifest as pretty JSON to `<out_dir>/manifest.json`.
    pub fn write(&self, out_dir: &Path) -> ForensicResult<()> {
        let mut w = BufWriter::new(File::create(out_dir.join(MANIFEST_FILE))?);
        serde_json::to_writer_pretty(&mut w, self)
            .map_err(|e| ForensicError::other("manifest", e.to_string()))?;
        w.write_all(b"\n")?;
        w.flush()?;
        Ok(())
    }
}

/// `relative/path -> sha256:<hex>` for every regular file under `out_dir` except the
/// manifest itself, walked in sorted order.
fn hash_outputs(out_dir: &Path) -> ForensicResult<BTreeMap<String, String>> {
    let mut outputs = BTreeMap::new();
    let mut pending = vec![out_dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                pending.push(path);
                continue;
            }
            if !file_type.is_file() {
                continue;
            }
            let relative = relative_name(out_dir, &path)?;
            if relative == MANIFEST_FILE {
                continue;
            }
            let address = Sha256::of_reader(&mut BufReader::new(File::open(&path)?))?;
            outputs.insert(relative, format!("sha256:{}", address.to_hex()));
        }
    }
    Ok(outputs)
}

fn relative_name(root: &Path, path: &Path) -> ForensicResult<String> {
    let relative = path
        .strip_prefix(root)
        .map_err(|e| ForensicError::other("manifest", e.to_string()))?;
    let parts: Option<Vec<&str>> = relative
        .components()
        .map(|c| c.as_os_str().to_str())
        .collect();
    parts.map(|p| p.join("/")).ok_or_else(|| {
        ForensicError::other(
            "manifest",
            format!("output path is not valid UTF-8: {}", relative.display()),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "frnsc_pipeline_manifest_{name}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn hashes_every_output_by_relative_path_except_itself() {
        let dir = scratch("hashes");
        fs::create_dir_all(dir.join("00-src")).unwrap();
        fs::write(dir.join("00-src/timeline.jsonl"), b"abc").unwrap();
        fs::write(dir.join("summary.json"), b"{}").unwrap();
        fs::write(dir.join(MANIFEST_FILE), b"stale").unwrap();

        let outputs = hash_outputs(&dir).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        let names: Vec<&str> = outputs.keys().map(String::as_str).collect();
        assert_eq!(names, ["00-src/timeline.jsonl", "summary.json"]);
        assert_eq!(
            outputs["00-src/timeline.jsonl"],
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn only_a_serial_run_is_reproducible() {
        let dir = scratch("modes");
        let catalog = Catalog::from_entries(Vec::new());
        let serial = RunManifest::build(&dir, &catalog, "serial", BTreeSet::new()).unwrap();
        let parallel = RunManifest::build(&dir, &catalog, "parallel", BTreeSet::new()).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert!(serial.reproducible);
        assert!(!parallel.reproducible);
    }
}
