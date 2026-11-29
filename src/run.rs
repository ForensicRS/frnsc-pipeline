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
    pub gaps: Vec<GapSummary>,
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
}

/// Counts of a source's inventory (`inventory.jsonl`).
#[derive(Debug, Default, Serialize)]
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
        let (mut summary, used) = if opts.parallel {
            run_parallel(source, catalog, &resolver, opts, &dir, store)?
        } else {
            run_serial(source, catalog, &resolver, opts, &dir, store)?
        };
        summary.dir = dir_name;
        components.extend(used);
        sources.push(summary);
    }
    let mode = if opts.parallel { "parallel" } else { "serial" };
    let summary = RunSummary {
        tool: env!("CARGO_PKG_NAME"),
        tool_version: env!("CARGO_PKG_VERSION"),
        host: opts.host.clone(),
        mode,
        sources,
        unmounted: evidence.unmounted.clone(),
        gaps: gaps(catalog),
    };
    let mut w = BufWriter::new(File::create(opts.out_dir.join("summary.json"))?);
    serde_json::to_writer_pretty(&mut w, &summary)
        .map_err(|e| ForensicError::other("summary", e.to_string()))?;
    w.write_all(b"\n")?;
    w.flush()?;
    drop(w);
    work.finish()?;
    // Last: it hashes everything written above.
    RunManifest::build(&opts.out_dir, catalog, mode, components)?.write(&opts.out_dir)?;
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
) -> Option<Finding> {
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
    Some(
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
    )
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
) -> ForensicResult<(SourceSummary, BTreeSet<ComponentRef>)> {
    let registry = catalog.parser_registry()?;
    let (inventory, inventory_summary) = inventory(source, resolver, dir)?;
    let sources = source.sources(resolver).with_inventory(inventory);
    let extra_findings: Vec<Finding> = no_catalog_finding(registry.descriptors(), &sources)
        .into_iter()
        .collect();
    let out = outputs(dir, source, &extra_findings)?;
    let ctx = context(opts, store);
    let store = ctx.provenance_store();
    let mut pipeline = TriagePipeline::builder()
        .context(ctx)
        .parsers_from(&registry)
        .analyzer(Box::new(ExecutionCorrelator::new()))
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
    let summary = SourceSummary {
        label: source.label.clone(),
        locator: source.locator.to_string(),
        dir: String::new(),
        registry: source.registry.is_some(),
        parsers_run: result.parsers_run,
        parsers_skipped,
        records: result.items_processed,
        findings: result.findings_count
            + source.findings.len() as u64
            + extra_findings.len() as u64,
        errors: result.errors.iter().map(|e| e.to_string()).collect(),
        errors_total: result.errors.total(),
        errors_by_kind: by_kind(result.errors.by_kind()),
        inventory: inventory_summary,
    };
    Ok((summary, components))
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
    let extra_findings: Vec<Finding> =
        no_catalog_finding(catalog.parsers().map(|(_, p)| p.descriptor()), &sources)
            .into_iter()
            .collect();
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
    let summary = SourceSummary {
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
        records: result.items_processed,
        findings: result.findings_count
            + source.findings.len() as u64
            + extra_findings.len() as u64,
        errors: result
            .errors
            .iter()
            .map(|(task, e)| format!("{task}: {e}"))
            .collect(),
        errors_total: result.errors.total(),
        errors_by_kind: by_kind(result.errors.by_kind()),
        inventory: inventory_summary,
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
