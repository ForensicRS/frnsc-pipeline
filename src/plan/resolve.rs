//! `plan lock`: a plan resolved against one case.
//!
//! For each source the evidence layer opens:
//!
//! 1. the source is listed once into an inventory, exactly as a run lists it, and the
//!    inventory's digest is locked;
//! 2. each task's selectors are located against that inventory through the same
//!    [`ParseContext::locate_artifact_files`] the parsers use, with the source's registry for
//!    per-user expansion;
//! 3. each located file is offered to the [`companion_factories`], and the companions of the
//!    file sets they group it into (an ESE database's logs and checkpoint, a SQLite database's
//!    WAL and journal) are locked with it, because parsers replay them;
//! 4. the hive `Registry` is built over a [`RecordingFs`] to learn which files it reads;
//! 5. every distinct file is hashed once (sha256, read in 64 KiB chunks), when it becomes an
//!    input and not before (forensic-rs ADR-0008).
//!
//! Tasks are locked in parser id order, the order a run executes them in. Nothing here depends
//! on where the evidence sits on disk or on the clock.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use forensic_rs::inventory::{hash_entry, EntryKind, InventoryEntry};
use forensic_rs::prelude::*;

use super::fs::RecordingFs;
use super::lock::{this_engine, Lock, LockedBackend, LockedInput, LockedSource, LockedTask};
use super::model::{Plan, Selector, Task};
use super::{path_key, plan_error, validate};
use crate::catalog::Catalog;
use crate::digest::Sha256;
use crate::evidence::{self, Evidence, EvidenceSource};

/// The id a lock gives the hive registry backend.
pub const REGISTRY_BACKEND: &str = "Registry (frnsc-hive)";

/// Factories that group a file with the companions beside it (`Mounted::FileSet`), by name
/// alone, without reading them. They are not in the run's resolver (they would change what
/// the inventory says each file is); a lock uses them to find what a parser replays besides
/// the file a definition names, and records them as components.
pub fn companion_factories() -> Vec<Arc<dyn FormatFactory>> {
    vec![
        Arc::new(frnsc_esedb::ese::format::EseLogSetFactory),
        Arc::new(frnsc_sqlite::sqlite::factory::SqliteWalSetFactory),
    ]
}

/// The companions of the file at `path`: every non-primary member of each file set a
/// [`companion_factories`] factory groups it into, sorted.
fn companions(
    vfs: &Arc<dyn FileSystem>,
    path: &str,
    factories: &[Arc<dyn FormatFactory>],
) -> ForensicResult<BTreeSet<String>> {
    let locator = EvidenceLocator::root().push(LocatorSegment::Path(FPathBuf::from(path)));
    let limits = Limits::default();
    let spill = MemorySpillStore::default();
    let cancellation = CancellationToken::new();
    let ctx = MountContext::new(vfs, &locator, &limits, 0, &spill, None, &cancellation);
    let mut found = BTreeSet::new();
    for factory in factories {
        let mut file = vfs.open(FPath::new(path))?;
        if factory.probe(file.as_mut(), &ctx)? == ProbeScore::No {
            continue;
        }
        let Mounted::FileSet(set) = factory.mount(file, &ctx)? else {
            continue;
        };
        for member in set.members() {
            if matches!(member.role, FileSetRole::Primary) {
                continue;
            }
            if let Some(LocatorSegment::Path(companion)) = member.locator.last() {
                found.insert(path_key(companion.as_str(), CaseSensitivity::Sensitive));
            }
        }
    }
    Ok(found)
}

/// Case input a lock records alongside the plan.
pub struct LockOptions {
    /// Host name stamped on every record.
    pub host: String,
    /// The acquisition as given on the command line, or `None` for the default by input kind.
    pub acquisition: Option<String>,
    /// Scratch space for the inventories (never inside the evidence); removed afterwards.
    pub work_dir: PathBuf,
}

/// Resolves `plan` against `evidence`. Fails when the plan does not validate, when a selector
/// cannot be located cleanly, or when an input cannot be read: a lock is complete or it is not
/// written.
pub fn lock(
    plan: &Plan,
    evidence: &Evidence,
    catalog: &Catalog,
    opts: &LockOptions,
) -> ForensicResult<Lock> {
    let problems = validate::validate(plan, catalog, &frnsc_artifacts::CATALOG);
    if !problems.is_empty() {
        return Err(plan_error(format!(
            "the plan does not validate:\n{}",
            problems.join("\n")
        )));
    }
    let registry = catalog.parser_registry()?;
    let resolver = Arc::new(catalog.resolver(None));
    let mut components = resolver.components();
    let mut tasks: BTreeMap<&str, &Task> = BTreeMap::new();
    for task in &plan.tasks {
        let parser = registry
            .get(&task.parser)
            .ok_or_else(|| plan_error(format!("no parser {}", task.parser)))?;
        components.insert(ComponentRef::of_parser(parser.as_ref()));
        tasks.insert(task.parser.as_str(), task);
    }
    for analyzer in validate::analyzers() {
        if plan.analyzers.iter().any(|a| a == analyzer.name()) {
            components.insert(ComponentRef::of_analyzer(analyzer.as_ref()));
        }
    }
    let companion_factories = companion_factories();
    for factory in &companion_factories {
        components.insert(ComponentRef::of_format(factory.as_ref()));
    }

    let work = opts.work_dir.join(format!("lock-{}", std::process::id()));
    if work.exists() {
        fs::remove_dir_all(&work)?;
    }
    fs::create_dir_all(&work)?;
    let sources = evidence
        .sources
        .iter()
        .enumerate()
        .map(|(index, source)| {
            lock_source(
                source,
                &resolver,
                &registry,
                &tasks,
                &companion_factories,
                &work.join(format!("{index:02}-inventory.jsonl")),
            )
        })
        .collect::<ForensicResult<Vec<_>>>();
    fs::remove_dir_all(&work)?;
    let _ = fs::remove_dir(&opts.work_dir);

    Ok(Lock {
        lock_version: super::lock::LOCK_VERSION,
        plan: plan.digest(),
        engine: this_engine(),
        kb_commit: frnsc_artifacts::KB_COMMIT.to_string(),
        host: opts.host.clone(),
        acquisition: opts.acquisition.clone(),
        components,
        analyzers: {
            let mut names = plan.analyzers.clone();
            names.sort();
            names
        },
        sources: sources?,
    })
}

fn lock_source(
    source: &EvidenceSource,
    resolver: &Arc<MountResolver>,
    registry: &ParserRegistry,
    tasks: &BTreeMap<&str, &Task>,
    companion_factories: &[Arc<dyn FormatFactory>],
    inventory_path: &Path,
) -> ForensicResult<LockedSource> {
    let (inventory, _) = crate::run::build_inventory(&source.vfs, resolver, inventory_path)?;
    let inventory_digest = super::sha256_of_reader(&mut std::io::BufReader::new(fs::File::open(
        inventory_path,
    )?))?;
    let sources = source.sources(resolver).with_inventory(Arc::new(inventory));
    let triage = TriageContext::default();
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let mut hashes = Hashes::new(&source.vfs);

    let mut backends = Vec::new();
    let recording = Arc::new(RecordingFs::new(Arc::clone(&source.vfs)));
    let (hives, _) = evidence::registry_from(&(Arc::clone(&recording) as Arc<dyn FileSystem>));
    if hives.is_some() {
        let mut inputs = Vec::new();
        for path in recording.opened() {
            inputs.push(hashes.input(&path, None, None, None)?);
        }
        backends.push(LockedBackend {
            id: REGISTRY_BACKEND.to_string(),
            inputs,
        });
    }
    drop(hives);

    let mut locked_tasks = Vec::new();
    for (id, task) in tasks {
        let parser = registry
            .get(id)
            .ok_or_else(|| plan_error(format!("no parser {id}")))?;
        let names: Vec<&str> = task
            .select
            .iter()
            .map(|s| match s {
                Selector::Definition(name) => name.as_str(),
            })
            .collect();
        let located = ctx.locate_artifact_files(&names)?;
        if let Some(e) = located.errors.first() {
            return Err(plan_error(format!(
                "{id}: locating {} in {} failed: {e}",
                names.join(", "),
                source.label
            )));
        }
        // By path: a file located twice, or both located and a companion, is one input.
        let mut inputs: BTreeMap<String, LockedInput> = BTreeMap::new();
        let mut directories = Vec::new();
        let mut found: BTreeSet<&str> = BTreeSet::new();
        for file in &located.files {
            found.insert(file.definition.as_ref());
            if source.vfs.metadata(file.path.as_path())?.file_type == VFileType::Directory {
                directories.push(path_key(file.path.as_str(), CaseSensitivity::Sensitive));
                continue;
            }
            let artifact = (file.artifact != file.definition).then(|| file.artifact.to_string());
            let input = hashes.input(
                file.path.as_str(),
                Some(file.definition.to_string()),
                artifact,
                file.sid.clone(),
            )?;
            inputs.insert(input.path.clone(), input);
        }
        let primaries: Vec<(String, Option<String>)> = inputs
            .values()
            .map(|i| (i.path.clone(), i.sid.clone()))
            .collect();
        for (primary, sid) in primaries {
            for companion in companions(&source.vfs, &primary, companion_factories)? {
                if inputs.contains_key(&companion) {
                    continue;
                }
                let mut input = hashes.input(&companion, None, None, sid.clone())?;
                input.companion_of = Some(primary.clone());
                inputs.insert(input.path.clone(), input);
            }
        }
        locked_tasks.push(LockedTask {
            parser: id.to_string(),
            version: parser.descriptor().version.to_string(),
            inputs: inputs.into_values().collect(),
            unresolved: names
                .iter()
                .filter(|n| !found.contains(**n))
                .map(|n| n.to_string())
                .collect(),
            directories,
        });
    }
    Ok(LockedSource {
        label: source.label.clone(),
        locator: source.locator.to_string(),
        inventory: inventory_digest,
        backends,
        tasks: locked_tasks,
    })
}

/// Hashes each distinct file of one source once.
struct Hashes<'a> {
    vfs: &'a Arc<dyn FileSystem>,
    seen: BTreeMap<String, (u64, String)>,
}

impl<'a> Hashes<'a> {
    fn new(vfs: &'a Arc<dyn FileSystem>) -> Self {
        Self {
            vfs,
            seen: BTreeMap::new(),
        }
    }

    fn input(
        &mut self,
        path: &str,
        definition: Option<String>,
        artifact: Option<String>,
        sid: Option<String>,
    ) -> ForensicResult<LockedInput> {
        let path = path_key(path, CaseSensitivity::Sensitive);
        let (size, sha256) = match self.seen.get(&path) {
            Some(known) => known.clone(),
            None => {
                let known = hash_file(self.vfs.as_ref(), &path)?;
                self.seen.insert(path.clone(), known.clone());
                known
            }
        };
        Ok(LockedInput {
            path,
            definition,
            artifact,
            sid,
            companion_of: None,
            size,
            sha256,
        })
    }
}

/// Size and `sha256:<hex>` of the file at `path`, streamed.
pub(crate) fn hash_file(vfs: &dyn FileSystem, path: &str) -> ForensicResult<(u64, String)> {
    let size = vfs.metadata(FPath::new(path))?.size;
    let entry = InventoryEntry {
        path: path.to_string(),
        kind: EntryKind::File,
        size: Some(size),
        attributes: 0,
        format: None,
        format_score: None,
        link_target: None,
    };
    let address = hash_entry(vfs, &entry, Box::new(Sha256::new()))
        .map_err(|e| plan_error(format!("hashing {path}: {e}")))?;
    Ok((size, format!("sha256:{}", address.to_hex())))
}

#[cfg(test)]
mod tests {
    use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;

    use super::*;

    /// The first page of an empty SQLite database: enough for the format sniff.
    fn sqlite_header() -> Vec<u8> {
        let mut page = vec![0u8; 4096];
        page[..16].copy_from_slice(b"SQLite format 3\0");
        page[16..18].copy_from_slice(&4096u16.to_be_bytes());
        page[18] = 1;
        page[19] = 1;
        page[21] = 64;
        page[22] = 32;
        page[23] = 32;
        page
    }

    #[test]
    fn a_databases_wal_and_journal_are_its_companions() {
        let vfs: Arc<dyn FileSystem> = Arc::new(
            InMemoryVirtualFileSystem::new()
                .with_file("Users/u/History", sqlite_header())
                .with_file("Users/u/History-wal", b"wal".to_vec())
                .with_file("Users/u/History-journal", b"journal".to_vec())
                .with_file("Users/u/Other-wal", b"not this one".to_vec()),
        );
        let found = companions(&vfs, "Users/u/History", &companion_factories()).unwrap();
        assert_eq!(
            found.into_iter().collect::<Vec<_>>(),
            vec![
                "Users/u/History-journal".to_string(),
                "Users/u/History-wal".to_string()
            ]
        );
        let none = companions(&vfs, "Users/u/History-wal", &companion_factories()).unwrap();
        assert!(none.is_empty(), "{none:?}");
    }
}
