//! Runs every catalog parser over every evidence source and writes the results.
//!
//! Output layout (`<out>/`):
//!
//! ```text
//! summary.json                  what ran, what was skipped, errors, unmounted volumes, gaps
//! manifest.json                 every component and version, and the sha256 of every file above
//! <source>/inventory.jsonl      every entry of the source, once, in walk order, with its format
//! <source>/timeline.jsonl       one line per record, with its provenance id and confidence
//! <source>/provenance.json      the provenance side table those ids index into
//! <source>/findings.jsonl       findings: analyzers, anomaly tallies, parser failures, hive integrity
//! ```
//!
//! One directory per source: records of two volumes are never interleaved. The serial run is
//! deterministic (same input, byte-identical output, so an identical `manifest.json`); the
//! parallel run writes records in completion order, and its manifest says it is not
//! reproducible.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use forensic_rs::prelude::*;
use serde::Serialize;

use crate::analyzers::ExecutionCorrelator;
use crate::catalog::{Catalog, Component};
use crate::evidence::{Evidence, EvidenceSource, Unmounted};
use crate::kb;
use crate::manifest::RunManifest;
use crate::plan::fs::{LockedFs, NotOffered};
use crate::remnants::{self, DatabaseSummary};
use crate::skip::{self, SkippedParser};

pub struct RunOptions {
    pub out_dir: PathBuf,
    /// Host name stamped on every record. It is analyst input: nothing here guesses it.
    pub host: String,
    pub parallel: bool,
    pub workers: Option<usize>,
    /// Where file-backed stores spill during the run (forensic-rs ADR-0008). `None`:
    /// `<out_dir>/.work`. The run works in its own subdirectory there and removes it when it
    /// succeeds; nothing in it is part of the output.
    pub work_dir: Option<PathBuf>,
}

/// The run's scratch space: a subdirectory of the work directory, one shared read cache, and
/// a file-backed provenance store per source.
struct WorkDir {
    root: PathBuf,
    run: PathBuf,
    cache: std::sync::Arc<forensic_rs::core::cache::BlockCache>,
}

impl WorkDir {
    fn open(opts: &RunOptions) -> ForensicResult<Self> {
        let root = opts
            .work_dir
            .clone()
            .unwrap_or_else(|| opts.out_dir.join(".work"));
        let run = root.join(format!("run-{}", std::process::id()));
        if run.exists() {
            fs::remove_dir_all(&run)?;
        }
        fs::create_dir_all(&run)?;
        Ok(Self {
            root,
            run,
            cache: forensic_rs::core::cache::BlockCache::with_limits(&Limits::default()),
        })
    }

    /// A provenance store for the source written to `dir_name`, kept in files.
    fn provenance_store(&self, dir_name: &str) -> ForensicResult<ProvenanceStore> {
        let dir = self.run.join(dir_name);
        fs::create_dir_all(&dir)?;
        let backend = crate::store::provenance::FileProvenanceBackend::create(&dir, &self.cache)?;
        Ok(ProvenanceStore::with_backend(Box::new(backend)))
    }

    /// Removes the run's subdirectory, and the work directory itself when that leaves it empty.
    fn finish(self) -> ForensicResult<()> {
        fs::remove_dir_all(&self.run)?;
        let _ = fs::remove_dir(&self.root);
        Ok(())
    }
}

#[derive(Debug, Serialize)]
pub struct RunSummary {
    pub tool: &'static str,
    pub tool_version: &'static str,
    pub host: String,
    pub mode: &'static str,
    pub sources: Vec<SourceSummary>,
    pub unmounted: Vec<Unmounted>,
    /// What was skipped, lost or left unread, over every source and the input itself.
    pub losses: Losses,
    pub gaps: Vec<GapSummary>,
}

/// Signals that input was skipped, lost or left unread. `total` is zero only when none was
/// seen. It counts signals, not distinct objects: an unreadable file can be both a parser error
/// and an inventory error. A locked run's refused opens are not losses (the lock asked for them),
/// and neither is a checksum finding on data that was still read.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Losses {
    /// `limits` plus `damage`, and the sum of the counts below them.
    pub total: u64,
    /// Parser errors from a limit of ours, such as the registry collector's key cap: the input
    /// may be sound, and what is past the limit was not read. A crafted input can trip one too.
    pub limits: u64,
    /// Everything else: damaged, missing or unreadable input, and input left out.
    pub damage: u64,
    /// Every parser error (`errors_total`).
    pub parser_errors: u64,
    /// Parts of a source that could not be opened, such as a hive that does not parse.
    pub source_errors: u64,
    /// Hives in which a parser's read met cells it could not use.
    pub registry_reads: u64,
    /// Dirty hives read without their transaction logs.
    pub unreplayed_hives: u64,
    /// SRUM and UAL databases whose remnants were not searched whole.
    pub unsearched_databases: u64,
    /// Entries or subtrees the inventory could not read.
    pub inventory_errors: u64,
    /// Parsers that could not look for their artifact for want of a catalog.
    pub parsers_without_catalog: u64,
    /// Parts of the input that did not become a source.
    pub unmounted: u64,
}

impl Losses {
    fn summed(mut self) -> Self {
        self.total = self.parser_errors
            + self.source_errors
            + self.registry_reads
            + self.unreplayed_hives
            + self.unsearched_databases
            + self.inventory_errors
            + self.parsers_without_catalog
            + self.unmounted;
        self.damage = self.total - self.limits;
        self
    }

    fn of_run(sources: &[SourceSummary], unmounted: usize) -> Self {
        let mut all = Self {
            unmounted: unmounted as u64,
            ..Self::default()
        };
        for one in sources.iter().map(|s| s.losses) {
            all.limits += one.limits;
            all.parser_errors += one.parser_errors;
            all.source_errors += one.source_errors;
            all.registry_reads += one.registry_reads;
            all.unreplayed_hives += one.unreplayed_hives;
            all.unsearched_databases += one.unsearched_databases;
            all.inventory_errors += one.inventory_errors;
            all.parsers_without_catalog += one.parsers_without_catalog;
        }
        all.summed()
    }

    fn of_source(
        source: &EvidenceSource,
        parser_errors: u64,
        limits: u64,
        registry_reads: u64,
        inventory: &InventorySummary,
        parsers_without_catalog: u64,
    ) -> Self {
        Self {
            limits,
            parser_errors,
            source_errors: source
                .findings
                .iter()
                .filter(|f| f.category == FindingCategory::ProcessingError)
                .count() as u64,
            registry_reads,
            unreplayed_hives: source
                .findings
                .iter()
                .filter(|f| {
                    f.metadata
                        .keys()
                        .any(|k| k == frnsc_hive::reader::UNREPLAYED_LOGS_METADATA)
                })
                .count() as u64,
            inventory_errors: inventory.errors,
            parsers_without_catalog,
            ..Self::default()
        }
        .summed()
    }
}

/// Appends what the hive reader could not use while the parsers read it to
/// `<dir>/findings.jsonl`, and returns how many findings that was.
fn hive_losses(source: &EvidenceSource, dir: &Path) -> ForensicResult<u64> {
    let losses = source
        .hives
        .as_ref()
        .map(|h| h.read_losses())
        .unwrap_or_default();
    if losses.is_empty() {
        return Ok(0);
    }
    let mut findings = OpenOptions::new()
        .append(true)
        .open(dir.join("findings.jsonl"))?;
    for finding in &losses {
        write_finding(&mut findings, finding)?;
    }
    Ok(losses.len() as u64)
}

/// The databases of a source (`crate::remnants`), their findings appended to the source's.
fn database_pass(
    sources: &TriageSources,
    opts: &RunOptions,
    dir: &Path,
    catalog: &Catalog,
) -> ForensicResult<remnants::Pass> {
    let pass = remnants::pass(
        sources,
        &context(opts, ProvenanceStore::new()),
        dir,
        catalog.recover_deleted(),
        catalog.replaying(),
    )?;
    if !pass.findings.is_empty() {
        let mut findings = OpenOptions::new()
            .append(true)
            .open(dir.join("findings.jsonl"))?;
        for finding in &pass.findings {
            write_finding(&mut findings, finding)?;
        }
    }
    Ok(pass)
}

/// One line of `recovered.jsonl`: a deleted key or value, never a live one.
#[derive(Serialize)]
struct RecoveredLine<'a> {
    kind: &'static str,
    hive: &'a str,
    /// Offset of the cell it was carved from, in the hive's bins.
    cell: Option<u32>,
    recovery: &'static str,
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_write: Option<ForensicTimestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data_type: Option<u32>,
    /// Absent when the value's data can no longer be traced to it.
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<serde_json::Value>,
}

/// A value's type code and data: numbers and strings as such, anything else as hex.
fn recovered_data(value: &RegValue) -> (u32, serde_json::Value) {
    use serde_json::Value;
    let hex = |b: &[u8]| Value::String(b.iter().map(|b| format!("{b:02x}")).collect());
    match value {
        RegValue::None => (0, Value::Null),
        RegValue::SZ(s) => (1, Value::String(s.as_str().to_string())),
        RegValue::ExpandSZ(s) => (2, Value::String(s.as_str().to_string())),
        RegValue::Binary(b) => (3, hex(b)),
        RegValue::DWord(n) => (4, Value::from(*n)),
        RegValue::DWordBigEndian(n) => (5, Value::from(*n)),
        RegValue::MultiSZ(s) => (
            7,
            Value::from(s.iter().map(|s| s.as_str().to_string()).collect::<Vec<_>>()),
        ),
        RegValue::QWord(n) => (11, Value::from(*n)),
        RegValue::Unknown { ty, data } => (*ty, hex(data)),
        other => (u32::MAX, Value::String(format!("{other:?}"))),
    }
}

fn cell_of(locus: Locus) -> Option<u32> {
    match locus {
        Locus::Hive { cell, .. } => Some(cell),
        _ => None,
    }
}

/// Carves every hive of `source` into `<dir>/recovered.jsonl`, one hive at a time. Returns the
/// number of items, and the number of hives that could not be scanned (each also a finding).
fn recover_deleted(source: &EvidenceSource, dir: &Path) -> ForensicResult<(u64, u64)> {
    let mut out = BufWriter::new(File::create(dir.join("recovered.jsonl"))?);
    let mut failures = Vec::new();
    let mut count = 0;
    let mut written = Ok(());
    if let Some(hives) = source.hives.as_ref() {
        hives.for_each_deleted(|hive, found| {
            let found = match found {
                Ok(found) => found,
                Err(e) => {
                    failures.push(Finding::from_error(
                        format!("recovering deleted items of hive {hive}"),
                        &e,
                    ));
                    return;
                }
            };
            let keys = found.keys.iter().map(|k| RecoveredLine {
                kind: "key",
                hive,
                cell: cell_of(k.locus()),
                recovery: "deleted_metadata",
                name: k.value().name.as_str(),
                parent: k.value().parent_hint.as_deref(),
                last_write: k.value().last_write,
                data_type: None,
                data: None,
            });
            let values = found.values.iter().map(|v| {
                let decoded = v.value().value.as_ref().map(recovered_data);
                RecoveredLine {
                    kind: "value",
                    hive,
                    cell: cell_of(v.locus()),
                    recovery: "deleted_metadata",
                    name: v.value().name.as_str(),
                    parent: None,
                    last_write: None,
                    data_type: decoded.as_ref().map(|d| d.0),
                    data: decoded.map(|d| d.1),
                }
            });
            for line in keys.chain(values) {
                if written.is_ok() {
                    written = serde_json::to_writer(&mut out, &line)
                        .map_err(|e| ForensicError::other("recovery", e.to_string()))
                        .and_then(|()| Ok(out.write_all(b"\n")?));
                    count += 1;
                }
            }
        });
    }
    written?;
    out.flush()?;
    if !failures.is_empty() {
        let mut findings = OpenOptions::new()
            .append(true)
            .open(dir.join("findings.jsonl"))?;
        for finding in &failures {
            write_finding(&mut findings, finding)?;
        }
    }
    Ok((count, failures.len() as u64))
}

#[derive(Debug, Serialize)]
pub struct SourceSummary {
    pub label: String,
    /// Where the source is, hop by hop from the input.
    pub locator: String,
    pub dir: String,
    pub registry: bool,
    pub parsers_run: Vec<String>,
    pub parsers_skipped: Vec<SkippedParser>,
    /// Parsers that failed to start (their error is in `errors`). Serial runs only: the
    /// parallel result does not tell a failed start from a parser error.
    pub parsers_failed: Vec<String>,
    /// Parsers that ran and wrote no record, in run order: the source holds nothing for them,
    /// or they missed it. Serial runs only (`None` in a parallel run, see `parsers`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parsers_empty: Option<Vec<String>>,
    /// Per parser that ran or failed to start: its records, findings and errors. Serial runs
    /// only: a parallel run counts by task, runs the correlated parsers as one module and does
    /// not report which parsers declined, so its counts would not be per parser.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parsers: Option<std::collections::BTreeMap<String, ParserCounts>>,
    pub records: u64,
    pub findings: u64,
    /// The first errors in full (forensic-rs keeps a bounded sample; every error is also a
    /// finding in `findings.jsonl`).
    pub errors: Vec<String>,
    /// Every error, kept or not.
    pub errors_total: u64,
    /// Every error by kind (`NotFound`, `Corrupt`, `Io`, ...).
    pub errors_by_kind: std::collections::BTreeMap<String, u64>,
    /// What the source's inventory listed.
    pub inventory: InventorySummary,
    pub losses: Losses,
    /// Deleted keys and values written to `recovered.jsonl`, when the run was asked for them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovered: Option<u64>,
    /// The SRUM and UAL databases found: what of each no parser reads, and its remnants.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub databases: Vec<DatabaseSummary>,
    /// For a locked run: what of the source is outside the lock, and what was refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock: Option<LockSummary>,
}

/// One parser's share of a source's run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ParserCounts {
    pub records: u64,
    pub findings: u64,
    pub errors: u64,
}

/// Each parser's counts, and those of the parsers in `ran` that wrote no record, in run order.
fn parser_counts(
    ran: &[String],
    stats: &std::collections::BTreeMap<String, forensic_rs::pipeline::parallel::TaskStats>,
) -> (
    std::collections::BTreeMap<String, ParserCounts>,
    Vec<String>,
) {
    let counts: std::collections::BTreeMap<String, ParserCounts> = stats
        .iter()
        .map(|(id, s)| {
            (
                id.clone(),
                ParserCounts {
                    records: s.items_processed,
                    findings: s.findings_count,
                    errors: s.errors_total,
                },
            )
        })
        .collect();
    let empty = ran
        .iter()
        .filter(|id| counts.get(*id).is_none_or(|c| c.records == 0))
        .cloned()
        .collect();
    (counts, empty)
}

/// What of a source is outside a locked run's lock: the files its parsers were not offered, and
/// the opens its view of the source refused (`crate::plan::fs::LockedFs`).
#[derive(Debug, Clone, Serialize)]
pub struct LockSummary {
    /// Files the lock does not name, left out of the inventory the parsers got.
    pub not_offered: NotOffered,
    /// Opens of an existing file the lock does not name, refused as "not found".
    pub denied_total: u64,
    /// The first of those paths, in path order: at most `crate::plan::fs::DENIED_SAMPLE` (100).
    pub denied: Vec<String>,
}

/// A run narrowed to a lock (`crate::plan::execute`): its plan and lock digests and, per source
/// in evidence order, what the run may read.
pub(crate) struct RunLock {
    pub plan: String,
    pub lock: String,
    /// sha256 of the approval the run was gated on (forensic-rs ADR-0009), if any.
    pub approval: Option<String>,
    pub sources: Vec<SourceLock>,
}

/// One source of a locked run.
pub(crate) struct SourceLock {
    /// The source with its filesystem replaced by the locked view, and its registry and
    /// integrity findings rebuilt over that view.
    pub view: EvidenceSource,
    pub fs: Arc<LockedFs>,
    /// The inventory listed and checked against the lock before the run.
    pub inventory_file: PathBuf,
    pub inventory_summary: InventorySummary,
    /// The locked tasks' parser ids.
    pub parsers: Vec<String>,
    /// The directories the locked tasks' selectors matched.
    pub directories: Vec<String>,
    pub correlator: bool,
    /// Every locked input, once: path, size and sha256. Checked before the run and again after
    /// it, so a file that changed while it was read can't end up in a manifest.
    pub inputs: Vec<(String, u64, String)>,
}

/// Counts of a source's inventory (`inventory.jsonl`).
#[derive(Debug, Default, Clone, Serialize)]
pub struct InventorySummary {
    pub files: u64,
    pub directories: u64,
    pub symlinks: u64,
    /// Files a format factory claims.
    pub probed: u64,
    /// Entries or subtrees that could not be read.
    pub errors: u64,
}

/// Lists `vfs` once into the JSONL file `path`, probing each file with `resolver`, and returns
/// it for the parsers to locate their artifacts against, instead of each walking the source
/// (forensic-rs ADR-0008). A lock builds the same listing, so its digest matches the run's.
pub(crate) fn build_inventory(
    vfs: &Arc<dyn FileSystem>,
    resolver: &MountResolver,
    path: &Path,
) -> ForensicResult<(crate::store::inventory::FileInventory, InventorySummary)> {
    let mut writer = crate::store::inventory::JsonlInventoryWriter::create(path)?;
    let stats = forensic_rs::inventory::InventoryBuilder::new()
        .probe_with(resolver)
        .build(vfs, &mut writer)?;
    let summary = InventorySummary {
        files: stats.files,
        directories: stats.directories,
        symlinks: stats.symlinks,
        probed: stats.probed,
        errors: stats.errors,
    };
    Ok((writer.into_inventory(), summary))
}

/// [`build_inventory`] of `source` into `<dir>/inventory.jsonl`.
fn inventory(
    source: &EvidenceSource,
    resolver: &MountResolver,
    dir: &Path,
) -> ForensicResult<(Arc<dyn forensic_rs::inventory::Inventory>, InventorySummary)> {
    let (inventory, summary) =
        build_inventory(&source.vfs, resolver, &dir.join("inventory.jsonl"))?;
    Ok((Arc::new(inventory), summary))
}

/// The parser errors that are a limit of ours.
fn at_a_limit(counts: &std::collections::BTreeMap<ErrorKind, u64>) -> u64 {
    counts.get(&ErrorKind::LimitExceeded).copied().unwrap_or(0)
}

fn by_kind(
    counts: &std::collections::BTreeMap<ErrorKind, u64>,
) -> std::collections::BTreeMap<String, u64> {
    counts
        .iter()
        .map(|(kind, n)| (format!("{kind:?}"), *n))
        .collect()
}

#[derive(Debug, Serialize)]
pub struct GapSummary {
    #[serde(rename = "crate")]
    pub crate_name: &'static str,
    pub artifact: &'static str,
    pub reason: &'static str,
}

pub fn gaps(catalog: &Catalog) -> Vec<GapSummary> {
    catalog
        .entries()
        .iter()
        .filter_map(|e| match e.component {
            Component::Gap { artifact, reason } => Some(GapSummary {
                crate_name: e.crate_name,
                artifact,
                reason,
            }),
            _ => None,
        })
        .collect()
}

/// Runs the pipeline over every source in `evidence` and writes `opts.out_dir`.
pub fn run(
    evidence: &Evidence,
    catalog: &Catalog,
    opts: &RunOptions,
) -> ForensicResult<RunSummary> {
    run_with(evidence, catalog, opts, None)
}

/// [`run`], narrowed to a lock when `lock` is given (serial only).
pub(crate) fn run_with(
    evidence: &Evidence,
    catalog: &Catalog,
    opts: &RunOptions,
    lock: Option<&RunLock>,
) -> ForensicResult<RunSummary> {
    if lock.is_some() && opts.parallel {
        return Err(ForensicError::other(
            "plan",
            "a locked run is serial: parallel output is not reproducible yet".to_string(),
        ));
    }
    fs::create_dir_all(&opts.out_dir)?;
    let resolver = Arc::new(catalog.resolver(None));
    let work = WorkDir::open(opts)?;
    // Every format factory the evidence layer or a parser could have mounted with.
    let mut components: BTreeSet<ComponentRef> = resolver.components();
    let mut sources = Vec::with_capacity(evidence.sources.len());
    for (index, source) in evidence.sources.iter().enumerate() {
        let dir_name = format!("{index:02}-{}", slug(&source.label));
        let dir = opts.out_dir.join(&dir_name);
        fs::create_dir_all(&dir)?;
        let store = work.provenance_store(&dir_name)?;
        let source_lock = lock.map(|l| &l.sources[index]);
        let (mut summary, used) = if opts.parallel {
            run_parallel(source, catalog, &resolver, opts, &dir, store)?
        } else {
            run_serial(source, catalog, &resolver, opts, &dir, store, source_lock)?
        };
        summary.dir = dir_name;
        components.extend(used);
        sources.push(summary);
    }
    let mode = if opts.parallel { "parallel" } else { "serial" };
    let losses = Losses::of_run(&sources, evidence.unmounted.len());
    let summary = RunSummary {
        tool: env!("CARGO_PKG_NAME"),
        tool_version: env!("CARGO_PKG_VERSION"),
        host: opts.host.clone(),
        mode,
        sources,
        unmounted: evidence.unmounted.clone(),
        losses,
        gaps: gaps(catalog),
    };
    let mut w = BufWriter::new(File::create(opts.out_dir.join("summary.json"))?);
    serde_json::to_writer_pretty(&mut w, &summary)
        .map_err(|e| ForensicError::other("summary", e.to_string()))?;
    w.write_all(b"\n")?;
    w.flush()?;
    drop(w);
    work.finish()?;
    if let Some(l) = lock {
        crate::plan::execute::recheck_inputs(l)?;
    }
    // Last: it hashes everything written above.
    let mut manifest =
        RunManifest::build(&opts.out_dir, catalog, mode, components)?.with_losses(losses);
    if let Some(l) = lock {
        manifest = manifest.with_lock(l.plan.clone(), l.lock.clone(), l.approval.clone());
    }
    manifest.write(&opts.out_dir)?;
    Ok(summary)
}

struct Outputs {
    timeline: BufWriter<File>,
    provenance: BufWriter<File>,
    findings: BufWriter<File>,
}

/// Creates the per-source files. Findings raised while opening the source go first, then
/// `extra`: findings this run itself raised before parsing started (e.g. a missing artifact
/// catalog — see [`no_catalog_finding`]).
fn outputs(dir: &Path, source: &EvidenceSource, extra: &[Finding]) -> ForensicResult<Outputs> {
    let mut findings = BufWriter::new(File::create(dir.join("findings.jsonl"))?);
    for f in source.findings.iter().chain(extra) {
        write_finding(&mut findings, f)?;
    }
    findings.flush()?;
    // The pipeline's finding sink appends after them.
    let findings = BufWriter::new(
        OpenOptions::new()
            .append(true)
            .open(dir.join("findings.jsonl"))?,
    );
    Ok(Outputs {
        timeline: BufWriter::new(File::create(dir.join("timeline.jsonl"))?),
        provenance: BufWriter::new(File::create(dir.join("provenance.json"))?),
        findings,
    })
}

fn write_finding(w: &mut impl Write, f: &Finding) -> ForensicResult<()> {
    serde_json::to_writer(&mut *w, f)
        .map_err(|e| ForensicError::other("findings", e.to_string()))?;
    w.write_all(b"\n")?;
    Ok(())
}

/// When `sources` carries no artifact catalog and at least one of `descriptors` declares
/// `Requirement::Artifact`, that parser is blind for this source: it cannot even check whether
/// its artifact is present. Raised as a `Finding` naming the affected parsers, not an error —
/// a catalog-less source is legitimate for a parser that needs none (e.g. NTFS's loose-file
/// parsers), so this stays silent unless a registered parser actually needed the catalog.
fn no_catalog_finding<'a>(
    descriptors: impl Iterator<Item = &'a ParserDescriptor>,
    sources: &TriageSources,
) -> Option<(Finding, u64)> {
    if sources.catalog().is_some() {
        return None;
    }
    let mut needs_catalog: Vec<String> = descriptors
        .filter(|d| kb::artifact_requirements(d).next().is_some())
        .map(|d| d.id.to_string())
        .collect();
    if needs_catalog.is_empty() {
        return None;
    }
    needs_catalog.sort();
    Some((
        Finding::new(
            FindingSeverity::Low,
            FindingCategory::Other("NoArtifactCatalog".to_string()),
            format!(
                "{} parser(s) skipped: no artifact catalog attached",
                needs_catalog.len()
            ),
        )
        .with_description(format!(
            "This source carries no ArtifactCatalog, so the following parser(s) that resolve \
             Requirement::Artifact could not check the evidence at all: {}. This is a \
             misconfigured run, not an empty one — see each parser's `no_catalog` entry in \
             `parsers_skipped`.",
            needs_catalog.join(", ")
        )),
        needs_catalog.len() as u64,
    ))
}

fn split_no_catalog(found: Option<(Finding, u64)>) -> (Vec<Finding>, u64) {
    match found {
        Some((finding, parsers)) => (vec![finding], parsers),
        None => (Vec::new(), 0),
    }
}

fn context(opts: &RunOptions, store: ProvenanceStore) -> TriageContext {
    TriageContext::new(opts.host.clone(), "default").with_provenance_store(store)
}

fn run_serial(
    source: &EvidenceSource,
    catalog: &Catalog,
    resolver: &Arc<MountResolver>,
    opts: &RunOptions,
    dir: &Path,
    store: ProvenanceStore,
    lock: Option<&SourceLock>,
) -> ForensicResult<(SourceSummary, BTreeSet<ComponentRef>)> {
    let (registry, source, inventory, inventory_summary, not_offered) = match lock {
        None => {
            let (inventory, summary) = inventory(source, resolver, dir)?;
            let registry = catalog.parser_registry()?;
            (registry, source, inventory, summary, NotOffered::default())
        }
        Some(l) => {
            // The listing checked against the lock is the one written out. Moved, not copied:
            // nothing of the check may be left in the work directory for the manifest to hash
            // when that directory is inside the output.
            let path = dir.join("inventory.jsonl");
            if fs::rename(&l.inventory_file, &path).is_err() {
                fs::copy(&l.inventory_file, &path)?;
                fs::remove_file(&l.inventory_file)?;
            }
            let whole = crate::store::inventory::FileInventory::open(&path)?;
            let (offered, not_offered) = l.fs.offer(&whole, &l.directories)?;
            let all = catalog.parser_registry()?;
            let mut registry = ParserRegistry::new();
            for id in &l.parsers {
                let parser = all.get(id).ok_or_else(|| {
                    ForensicError::other("plan", format!("no parser {id} in this build"))
                })?;
                registry.register(Arc::new(HideRefusals {
                    inner: Arc::clone(parser),
                    fs: Arc::clone(&l.fs),
                }))?;
            }
            let inventory: Arc<dyn forensic_rs::inventory::Inventory> = Arc::new(offered);
            let summary = l.inventory_summary.clone();
            (registry, &l.view, inventory, summary, not_offered)
        }
    };
    let sources = source.sources(resolver).with_inventory(inventory);
    let (extra_findings, without_catalog) =
        split_no_catalog(no_catalog_finding(registry.descriptors(), &sources));
    let out = outputs(dir, source, &extra_findings)?;
    let ctx = context(opts, store);
    let store = ctx.provenance_store();
    let mut builder = TriagePipeline::builder()
        .context(ctx)
        .parsers_from(&registry);
    if lock.is_none_or(|l| l.correlator) {
        builder = builder.analyzer(Box::new(ExecutionCorrelator::new()));
    }
    let mut pipeline = builder
        .sink(Box::new(
            ProvenanceJsonlSink::new(out.timeline, out.provenance, store).with_tool_version(
                concat!(env!("CARGO_PKG_NAME"), " ", env!("CARGO_PKG_VERSION")),
            ),
        ))
        .sink(Box::new(JsonlFindingSink::new(out.findings)))
        .on_parser_error(ErrorAction::Continue)
        .build()?;
    let components = pipeline.components();
    let result = pipeline.run(&sources)?;
    // The sinks own the output files: release them before appending to the findings.
    drop(pipeline);
    let (lock_summary, lock_findings) = match lock {
        Some(l) => lock_summary(l, not_offered, dir)?,
        None => (None, 0),
    };
    let (recovered, unrecovered) = match catalog.recover_deleted() {
        true => recover_deleted(source, dir).map(|(n, failed)| (Some(n), failed))?,
        false => (None, 0),
    };
    let databases = database_pass(&sources, opts, dir, catalog)?;
    let unsearched = databases.findings.len() as u64;
    let registry_reads = hive_losses(source, dir)? + unrecovered;
    let left_out = lock.map_or(0, |l| refused_by_the_lock(l, result.errors.kept()));
    let losses = Losses {
        unsearched_databases: unsearched,
        ..Losses::of_source(
            source,
            result.errors.total() - left_out,
            at_a_limit(result.errors.by_kind()),
            registry_reads,
            &inventory_summary,
            without_catalog,
        )
    }
    .summed();
    let parsers_skipped = result
        .parsers_skipped
        .into_iter()
        .map(|id| {
            let (reason, detail) = match registry.get(&id) {
                Some(parser) => skip::classify(parser.descriptor(), &sources),
                None => (
                    skip::SkipReason::Declined,
                    "parser id not found in this run's registry".to_string(),
                ),
            };
            SkippedParser {
                parser: id,
                reason,
                detail,
            }
        })
        .collect();
    let (parsers, parsers_empty) = parser_counts(&result.parsers_run, &result.parser_stats);
    let summary = SourceSummary {
        recovered,
        databases: databases.databases,
        label: source.label.clone(),
        locator: source.locator.to_string(),
        dir: String::new(),
        registry: source.registry.is_some(),
        parsers_run: result.parsers_run,
        parsers_skipped,
        parsers_failed: result.parsers_failed,
        parsers_empty: Some(parsers_empty),
        parsers: Some(parsers),
        records: result.items_processed,
        findings: result.findings_count
            + source.findings.len() as u64
            + extra_findings.len() as u64
            + lock_findings
            + registry_reads
            + unsearched,
        errors: result.errors.iter().map(|e| e.to_string()).collect(),
        errors_total: result.errors.total(),
        errors_by_kind: by_kind(result.errors.by_kind()),
        inventory: inventory_summary,
        losses,
        lock: lock_summary,
    };
    Ok((summary, components))
}

/// Whether `error` is only the lock refusing a file the plan left out: that file was not asked
/// for, so it is no loss.
fn is_refusal(fs: &LockedFs, error: &ForensicError) -> bool {
    error.kind() == ErrorKind::NotFound && error.path().is_some_and(|p| fs.is_refused(p))
}

/// A parser of a locked run, without the errors that are only refusals. A parser that searches the
/// filesystem itself instead of the inventory (the Linux and NTFS ones) gets one for each file
/// the plan left out, which can be more than the pipeline keeps, so they cannot be told apart
/// afterwards. The view counts them and one finding reports them.
struct HideRefusals {
    inner: Arc<dyn ArtifactParserFactory>,
    fs: Arc<LockedFs>,
}

impl ArtifactParserFactory for HideRefusals {
    fn descriptor(&self) -> &ParserDescriptor {
        self.inner.descriptor()
    }

    fn can_parse(&self, ctx: &ParseContext<'_>) -> bool {
        self.inner.can_parse(ctx)
    }

    fn open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
        let fs = Arc::clone(&self.fs);
        Ok(match self.inner.open(ctx)? {
            ParserRun::Pull(stream) => ParserRun::pull(
                stream.filter(move |item| !item.as_ref().is_err_and(|e| is_refusal(&fs, e))),
            ),
            ParserRun::Push(drive) => {
                ParserRun::push(move |out| drive(&mut HidingOutput { out, fs }))
            }
        })
    }
}

struct HidingOutput<'a> {
    out: &'a mut dyn ParserOutput,
    fs: Arc<LockedFs>,
}

impl ParserOutput for HidingOutput<'_> {
    fn emit(&mut self, record: ForensicResult<ForensicData>) -> OutputFlow {
        if record.as_ref().is_err_and(|e| is_refusal(&self.fs, e)) {
            return OutputFlow::Continue;
        }
        self.out.emit(record)
    }
}

/// The refusals among the kept errors: what `HideRefusals` lets through, a parser failing to start
/// on a refused file, or a push parser returning a refusal as its result. Either may have left
/// locked files unread, so it stays listed. One past the kept errors is counted as a loss.
fn refused_by_the_lock(lock: &SourceLock, kept: &[ForensicError]) -> u64 {
    kept.iter().filter(|e| is_refusal(&lock.fs, e)).count() as u64
}

/// What was outside the lock, for the summary, and the refused opens as one finding appended to
/// `<dir>/findings.jsonl` when there were any. Deterministic: the view refuses by path alone,
/// whatever is on the evidence.
fn lock_summary(
    lock: &SourceLock,
    not_offered: NotOffered,
    dir: &Path,
) -> ForensicResult<(Option<LockSummary>, u64)> {
    let (total, sample) = lock.fs.denied();
    let summary = LockSummary {
        not_offered,
        denied_total: total,
        denied: sample.clone(),
    };
    if total == 0 {
        return Ok((Some(summary), 0));
    }
    let finding = Finding::new(
        FindingSeverity::Medium,
        FindingCategory::Other("ReadOutsideLock".to_string()),
        format!("{total} open(s) of a file the lock does not name were refused"),
    )
    .with_description(format!(
        "A locked run reads only the files its lock names, and offers its parsers no others. \
         A parser found these on the source by itself and tried them; they are not in the lock, \
         so their opens were answered \"not found\". If one of them matters, add the definition \
         that names it to the plan and lock it again. First {} in path order: {}",
        sample.len(),
        sample.join(", ")
    ));
    let mut findings = OpenOptions::new()
        .append(true)
        .open(dir.join("findings.jsonl"))?;
    write_finding(&mut findings, &finding)?;
    Ok((Some(summary), 1))
}

/// One task per parser, except the parsers the correlator needs: those run together in one
/// analysis module, because an analyzer only sees records of its own task.
fn run_parallel(
    source: &EvidenceSource,
    catalog: &Catalog,
    resolver: &Arc<MountResolver>,
    opts: &RunOptions,
    dir: &Path,
    store: ProvenanceStore,
) -> ForensicResult<(SourceSummary, BTreeSet<ComponentRef>)> {
    let (inventory, inventory_summary) = inventory(source, resolver, dir)?;
    let sources = source.sources(resolver).with_inventory(inventory);
    let (extra_findings, without_catalog) = split_no_catalog(no_catalog_finding(
        catalog.parsers().map(|(_, p)| p.descriptor()),
        &sources,
    ));
    let out = outputs(dir, source, &extra_findings)?;
    let ctx = context(opts, store);
    let store = ctx.provenance_store();
    let correlator = ExecutionCorrelator::new();
    let wanted = correlator.supported_artifacts();

    let mut builder = ParallelPipeline::builder().context(ctx);
    if let Some(n) = opts.workers {
        builder = builder.workers(n);
    }
    let mut module =
        AnalysisModuleBuilder::new("execution_correlator").analyzer(Box::new(correlator));
    let mut names = Vec::new();
    for (_, parser) in catalog.parsers() {
        let id = parser.descriptor().id.to_string();
        names.push(id.clone());
        if wanted.iter().any(|a| parser.descriptor().handles(a)) {
            module = module.parser(Arc::clone(parser));
        } else {
            let s = sources.clone();
            let task = StandardParallelTaskBuilder::new(id)
                .parser(Arc::clone(parser))
                .sources(move || s)
                .on_error(ErrorAction::Continue)
                .build()?;
            builder = builder.task(Box::new(task));
        }
    }
    let s = sources.clone();
    builder = builder.module(
        module
            .sources(move || s)
            .on_error(ErrorAction::Continue)
            .build()?,
    );
    let mut pipeline = builder
        .sink(Box::new(
            ProvenanceJsonlSink::new(out.timeline, out.provenance, store).with_tool_version(
                concat!(env!("CARGO_PKG_NAME"), " ", env!("CARGO_PKG_VERSION")),
            ),
        ))
        .sink(Box::new(JsonlFindingSink::new(out.findings)))
        .build()?;
    // Before `run`, which consumes the tasks.
    let components = pipeline.components();
    let result = pipeline.run()?;
    // The sinks own the output files: release them before appending to the findings.
    drop(pipeline);
    let (recovered, unrecovered) = match catalog.recover_deleted() {
        true => recover_deleted(source, dir).map(|(n, failed)| (Some(n), failed))?,
        false => (None, 0),
    };
    let databases = database_pass(&sources, opts, dir, catalog)?;
    let unsearched = databases.findings.len() as u64;
    let registry_reads = hive_losses(source, dir)? + unrecovered;
    let losses = Losses {
        unsearched_databases: unsearched,
        ..Losses::of_source(
            source,
            result.errors.total(),
            at_a_limit(result.errors.by_kind()),
            registry_reads,
            &inventory_summary,
            without_catalog,
        )
    }
    .summed();
    let summary = SourceSummary {
        recovered,
        databases: databases.databases,
        label: source.label.clone(),
        locator: source.locator.to_string(),
        dir: String::new(),
        registry: source.registry.is_some(),
        // The parallel result reports tasks, not parsers; list the parsers it was given.
        parsers_run: names,
        // The parallel pipeline does not report which parser tasks declined via `can_parse`
        // (`ParallelPipelineResult` carries no such list) — a pre-existing gap in that result
        // type, not something to paper over here with a guess.
        parsers_skipped: Vec::new(),
        parsers_failed: Vec::new(),
        parsers_empty: None,
        parsers: None,
        records: result.items_processed,
        findings: result.findings_count
            + source.findings.len() as u64
            + extra_findings.len() as u64
            + registry_reads
            + unsearched,
        errors: result
            .errors
            .iter()
            .map(|(task, e)| format!("{task}: {e}"))
            .collect(),
        errors_total: result.errors.total(),
        errors_by_kind: by_kind(result.errors.by_kind()),
        inventory: inventory_summary,
        losses,
        lock: None,
    };
    Ok((summary, components))
}

/// `disk.raw/p1` -> `disk.raw_p1`: safe as a directory name, still recognizable.
fn slug(label: &str) -> String {
    let s: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let s = s.trim_matches('_');
    let tail: String = s
        .chars()
        .rev()
        .take(60)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    if tail.is_empty() {
        "source".into()
    } else {
        tail
    }
}
