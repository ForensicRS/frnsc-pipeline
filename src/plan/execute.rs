//! `plan run`: a lock, checked against the evidence and this build, then run over a view of
//! each source that reads only the locked files.
//!
//! Before anything is written, the run refuses when any of these differ from the lock: the
//! engine (tool, version, `Cargo.lock`), the knowledge-base commit, a component version, the
//! sources (count, labels, locators), a source's inventory digest, or any input's size or
//! sha256. Then each source is replaced by a [`LockedFs`] over its locked files (listing and
//! metadata whole, content only where the lock says), the hive registry is rebuilt over that
//! view, and the run's manifest names the plan and the lock.
//!
//! A run can be gated on an approval of its lock (forensic-rs ADR-0009): the caller checks it
//! with [`check_approval`], and the manifest then names the approval too.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use forensic_rs::prelude::*;

use super::fs::LockedFs;
use super::lock::{this_engine, Lock};
use super::resolve::hash_file;
use super::{plan_error, sha256_of_reader, validate};
use crate::catalog::Catalog;
use crate::evidence::{registry_from, Evidence, EvidenceSource};
use crate::run::{build_inventory, run_with, RunLock, RunOptions, RunSummary, SourceLock};
pub use frnsc_plan::approval::Approved;

/// At most this many differences are listed when a lock is refused.
const MAX_LISTED: usize = 20;

/// The approval gate (forensic-rs ADR-0009): `approval` (the file's bytes) must be an approval
/// that a `trusted` key signed, of exactly this lock (`lock_bytes`), its plan and its engine.
/// Refuses otherwise, before anything is read.
pub fn check_approval(
    lock_bytes: &[u8],
    approval: &[u8],
    trusted: &[frnsc_plan::keys::PublicKey],
) -> ForensicResult<Approved> {
    frnsc_plan::approval::check_for_lock(approval, lock_bytes, trusted)
        .map_err(|e| plan_error(format!("{e}; nothing was run")))
}

/// Runs `lock` (whose file's sha256 is `lock_digest`) over `evidence`. `opts.host` must be the
/// lock's host; `opts.parallel` must be off. `approval`, from [`check_approval`], gates the run
/// on an approval of this lock and is named in the manifest.
pub fn run_lock(
    lock: &Lock,
    lock_digest: &str,
    approval: Option<&Approved>,
    evidence: &Evidence,
    catalog: &Catalog,
    opts: &RunOptions,
) -> ForensicResult<RunSummary> {
    let mut problems = check_build(lock, catalog)?;
    if let Some(a) = approval {
        if a.approval.lock != lock_digest {
            problems.push(format!(
                "approval: it approves lock {}, this lock is {lock_digest}",
                a.approval.lock
            ));
        }
    }
    if opts.host != lock.host {
        problems.push(format!(
            "host: the lock says {}, the run was given {}",
            lock.host, opts.host
        ));
    }
    if evidence.sources.len() != lock.sources.len() {
        problems.push(format!(
            "sources: the lock has {}, the evidence opens as {}",
            lock.sources.len(),
            evidence.sources.len()
        ));
    }
    refuse_if_any(&problems)?;

    let work_root = opts
        .work_dir
        .clone()
        .unwrap_or_else(|| opts.out_dir.join(".work"));
    let work = work_root.join(format!("verify-{}", std::process::id()));
    if work.exists() {
        fs::remove_dir_all(&work)?;
    }
    fs::create_dir_all(&work)?;
    let checked = check_sources(lock, evidence, catalog, &work);
    let sources = match checked {
        Ok(sources) => sources,
        Err(e) => {
            // Leave nothing behind: not the work directory, not an empty output directory.
            let _ = fs::remove_dir_all(&work);
            let _ = fs::remove_dir(&work_root);
            let _ = fs::remove_dir(&opts.out_dir);
            return Err(e);
        }
    };
    let run_lock = RunLock {
        plan: lock.plan.clone(),
        lock: lock_digest.to_string(),
        approval: approval.map(|a| a.digest.clone()),
        sources,
    };
    let summary = run_with(evidence, catalog, opts, Some(&run_lock));
    let _ = fs::remove_dir_all(&work);
    let _ = fs::remove_dir(&work_root);
    summary
}

/// Differences between the lock and this build: engine, knowledge base, components.
fn check_build(lock: &Lock, catalog: &Catalog) -> ForensicResult<Vec<String>> {
    let mut problems = Vec::new();
    let engine = this_engine();
    if lock.engine != engine {
        problems.push(format!(
            "engine: the lock was made by {} {} ({}), this is {} {} ({})",
            lock.engine.tool,
            lock.engine.version,
            lock.engine.cargo_lock,
            engine.tool,
            engine.version,
            engine.cargo_lock
        ));
        // Which local crate's code differs, when that is the difference.
        let describe = |s: Option<&super::lock::EngineSource>| match s {
            Some(s) if s.dirty => format!("{} (dirty)", s.commit),
            Some(s) => s.commit.clone(),
            // Pinned by `Cargo.lock`, or a lock made before engines named their local crates.
            None => "not named".to_string(),
        };
        let names: BTreeSet<&str> = lock
            .engine
            .sources
            .iter()
            .chain(&engine.sources)
            .map(|s| s.name.as_str())
            .collect();
        for name in names {
            let (locked, here) = (
                lock.engine.sources.iter().find(|s| s.name == name),
                engine.sources.iter().find(|s| s.name == name),
            );
            if locked != here {
                problems.push(format!(
                    "engine: {name} was {} in the lock, is {} here",
                    describe(locked),
                    describe(here)
                ));
            }
        }
    }
    if lock.kb_commit != frnsc_artifacts::KB_COMMIT {
        problems.push(format!(
            "knowledge base: the lock was resolved against {}, this build has {}",
            lock.kb_commit,
            frnsc_artifacts::KB_COMMIT
        ));
    }
    let mut available: BTreeSet<ComponentRef> = catalog.resolver(None).components();
    let registry = catalog.parser_registry()?;
    for id in registry.ids() {
        if let Some(parser) = registry.get(id) {
            available.insert(ComponentRef::of_parser(parser.as_ref()));
        }
    }
    for analyzer in validate::analyzers() {
        available.insert(ComponentRef::of_analyzer(analyzer.as_ref()));
    }
    for factory in super::resolve::companion_factories() {
        available.insert(ComponentRef::of_format(factory.as_ref()));
    }
    for component in &lock.components {
        if !available.contains(component) {
            problems.push(format!(
                "component: {} {} {} is not in this build",
                component.kind.as_str(),
                component.id,
                component.version
            ));
        }
    }
    Ok(problems)
}

/// Lists each source again, compares it and every input with the lock, and builds the locked
/// view the run will use.
fn check_sources(
    lock: &Lock,
    evidence: &Evidence,
    catalog: &Catalog,
    work: &std::path::Path,
) -> ForensicResult<Vec<SourceLock>> {
    let resolver = catalog.resolver(None);
    let mut problems = Vec::new();
    let mut checked = Vec::new();
    for (index, (source, locked)) in evidence.sources.iter().zip(&lock.sources).enumerate() {
        let name = &locked.label;
        if source.label != locked.label || source.locator.to_string() != locked.locator {
            problems.push(format!(
                "source {index}: the lock has {} at {}, the evidence opens {} at {}",
                locked.label, locked.locator, source.label, source.locator
            ));
            continue;
        }
        let inventory_file = work.join(format!("{index:02}-inventory.jsonl"));
        let (_, inventory_summary) = build_inventory(&source.vfs, &resolver, &inventory_file)?;
        let digest = sha256_of_reader(&mut std::io::BufReader::new(fs::File::open(
            &inventory_file,
        )?))?;
        if digest != locked.inventory {
            problems.push(format!(
                "{name}: the inventory changed (paths, sizes or formats): locked {}, now {digest}",
                locked.inventory
            ));
        }
        let inputs = Lock::inputs_of(locked);
        let mut paths = BTreeSet::new();
        for input in &inputs {
            // A path locked twice (by two tasks) is hashed once.
            if !paths.insert(input.path.as_str()) {
                continue;
            }
            match hash_file(source.vfs.as_ref(), &input.path) {
                Ok((size, sha256)) if size == input.size && sha256 == input.sha256 => {}
                Ok((size, sha256)) => problems.push(format!(
                    "{name}: {} changed: locked {} bytes {}, now {size} bytes {sha256}",
                    input.path, input.size, input.sha256
                )),
                Err(e) => problems.push(format!("{name}: {} cannot be read: {e}", input.path)),
            }
        }
        let view = Arc::new(LockedFs::new(Arc::clone(&source.vfs), paths));
        let view_fs: Arc<dyn FileSystem> = Arc::clone(&view) as Arc<dyn FileSystem>;
        let (registry, findings) = registry_from(&view_fs);
        checked.push(SourceLock {
            view: EvidenceSource {
                label: source.label.clone(),
                locator: source.locator.clone(),
                vfs: view_fs,
                registry,
                acquisition: source.acquisition,
                findings,
            },
            fs: view,
            inventory_file: PathBuf::from(&inventory_file),
            inventory_summary,
            parsers: locked.tasks.iter().map(|t| t.parser.clone()).collect(),
            correlator: lock
                .analyzers
                .iter()
                .any(|a| a == crate::analyzers::ExecutionCorrelator::new().name()),
        });
    }
    refuse_if_any(&problems)?;
    Ok(checked)
}

fn refuse_if_any(problems: &[String]) -> ForensicResult<()> {
    if problems.is_empty() {
        return Ok(());
    }
    let mut listed: Vec<&str> = problems
        .iter()
        .take(MAX_LISTED)
        .map(String::as_str)
        .collect();
    let more = problems.len().saturating_sub(MAX_LISTED);
    let tail = format!("... and {more} more");
    if more > 0 {
        listed.push(&tail);
    }
    Err(plan_error(format!(
        "the lock does not match; nothing was run:\n{}",
        listed.join("\n")
    )))
}

/// The engine's part of verifying a seal (forensic-rs ADR-0007): runs the lock (`lock_bytes`)
/// again over `evidence` into `work_dir/rerun`, and compares the new `manifest.json` with the
/// sealed run's (`run_dir/manifest.json`) byte for byte. `run_lock` re-checks the inventory and
/// every input hash first, so this also proves the evidence still matches the lock. A run gated
/// on an approval is re-run through the same gate (`approval`, checked against `trusted`). The
/// work directory is removed afterwards. Never fails as a function: a failure is a failed check.
pub fn rerun_check(
    lock_bytes: &[u8],
    approval: Option<&[u8]>,
    trusted: &[frnsc_plan::keys::PublicKey],
    run_dir: &std::path::Path,
    evidence: &Evidence,
    catalog: &Catalog,
    work_dir: &std::path::Path,
) -> frnsc_plan::run::Check {
    let outcome = (|| -> Result<Vec<String>, String> {
        let lock =
            Lock::from_json(&String::from_utf8_lossy(lock_bytes)).map_err(|e| e.to_string())?;
        let digest = frnsc_plan::digest::sha256(lock_bytes);
        let approved = approval
            .map(|a| check_approval(lock_bytes, a, trusted))
            .transpose()
            .map_err(|e| e.to_string())?;
        let out = work_dir.join("rerun");
        if out.exists() {
            fs::remove_dir_all(&out).map_err(|e| e.to_string())?;
        }
        run_lock(
            &lock,
            &digest,
            approved.as_ref(),
            evidence,
            catalog,
            &RunOptions {
                out_dir: out.clone(),
                work_dir: Some(work_dir.join("rerun-work")),
                host: lock.host.clone(),
                parallel: false,
                workers: None,
            },
        )
        .map_err(|e| e.to_string())?;
        let manifest = crate::manifest::MANIFEST_FILE;
        let again = fs::read(out.join(manifest)).map_err(|e| e.to_string())?;
        let sealed = fs::read(run_dir.join(manifest)).map_err(|e| e.to_string())?;
        Ok(if again == sealed {
            Vec::new()
        } else {
            vec!["re-running the lock gives a different manifest".to_string()]
        })
    })();
    let _ = fs::remove_dir_all(work_dir);
    let problems = outcome.unwrap_or_else(|e| vec![format!("the re-run did not complete: {e}")]);
    frnsc_plan::run::Check::new(
        "rerun",
        problems,
        "re-running the lock over the evidence gives the sealed manifest, byte for byte",
    )
}
