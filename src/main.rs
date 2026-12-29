//! `frnsc-pipeline`: run the whole ForensicRS pipeline over evidence, or benchmark its parsers.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use forensic_rs::catalog::Os;
use forensic_rs::prelude::*;
use frnsc_pipeline::catalog::Catalog;
use frnsc_pipeline::fixtures::{self, Corpus, CorpusKind};
use frnsc_pipeline::kb::{KbReport, Status};
use frnsc_pipeline::plan::lock::Lock;
use frnsc_pipeline::plan::model::Plan;
use frnsc_pipeline::plan::resolve::{self, LockOptions};
use frnsc_pipeline::plan::validate;
use frnsc_pipeline::run::{self, RunOptions};
use frnsc_pipeline::{evidence, readiness};
use frnsc_plan::dsse::Envelope;
use frnsc_plan::keys::{ExaminerKey, PublicKey};
use frnsc_plan::run::RunFiles;
use frnsc_plan::statement::Proposer;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run every parser over a collection folder or a disk image.
    Run {
        /// A triage folder rooted at the system drive, or a raw / split-raw disk image.
        #[arg(long)]
        input: PathBuf,
        /// Output directory (created if missing).
        #[arg(long)]
        out: PathBuf,
        /// Host name to stamp on every record.
        #[arg(long)]
        host: String,
        /// How the evidence was acquired. Default: image-read for an image, remote-collection
        /// for a folder.
        #[arg(long, value_enum)]
        acquisition: Option<AcquisitionArg>,
        /// Use the parallel pipeline (record order is then not deterministic).
        #[arg(long)]
        parallel: bool,
        #[arg(long)]
        workers: Option<usize>,
        /// Scratch directory for file-backed stores (default: <out>/.work). Never inside the
        /// evidence; removed after a successful run.
        #[arg(long)]
        work_dir: Option<PathBuf>,
        /// Exit with status 3 when anything was skipped, lost or left unread (`losses` in
        /// summary.json and manifest.json). The output is written either way.
        #[arg(long)]
        fail_on_loss: bool,
        /// How many keys of one definition the registry collector takes (default 10000). Past
        /// it the definition is cut, which counts as a loss. Recorded in the manifest.
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        max_registry_keys: Option<u32>,
        /// Also carve deleted registry keys and values from unallocated cells into
        /// recovered.jsonl, and the remnants of SRUM, UAL, Windows Search, BITS and
        /// Windows Update databases into recovered-records.jsonl, both beside (never inside) the timeline. Recorded in the
        /// manifest.
        #[arg(long)]
        recover_deleted: bool,
        /// The most changed pages, in MiB, that replaying the transaction logs of an ESE
        /// database holds (default 256). Past it the database is read as the file has it. Reading
        /// the logs for history holds up to about four times this. Recorded in the manifest.
        #[arg(long)]
        replay_budget: Option<u32>,
    },
    /// List every crate the pipeline uses: parsers, formats, backends and gaps.
    Catalog {
        #[command(subcommand)]
        what: Option<CatalogCommand>,
    },
    /// Plans (what to run, by ForensicArtifacts definition) and their checks.
    Plan {
        // Boxed: its variants are far larger than the other commands (clippy's
        // large_enum_variant on Windows, where paths are bigger).
        #[command(subcommand)]
        what: Box<PlanCommand>,
    },
    /// MCP forensic mode over stdio (forensic-rs ADR-0010): an AI proposes plans, this engine
    /// locks and runs them, and the examiner approves each lock and seals each run in a
    /// terminal. stdout carries only JSON-RPC.
    Mcp {
        /// The case's evidence (folder or image), read-only.
        #[arg(long)]
        evidence: PathBuf,
        /// Where proposals, runs and the audit log go (created if missing). Never inside the
        /// evidence.
        #[arg(long)]
        case_dir: PathBuf,
        /// Host name every lock and record carries.
        #[arg(long)]
        host: String,
        /// How the evidence was acquired; locked with every plan.
        #[arg(long, value_enum)]
        acquisition: Option<AcquisitionArg>,
        /// The model that proposes the plans, as you declare it (approved and sealed with each
        /// plan).
        #[arg(long)]
        ai_model: String,
        /// An approver's .pub file (repeatable): a lock runs only with an approval one of
        /// them signed.
        #[arg(long, required = true)]
        trust: Vec<PathBuf>,
    },
    /// Benchmark every parser for pipeline readiness.
    Bench {
        /// Also run the checks over this evidence (folder or image; repeatable).
        #[arg(long)]
        evidence: Vec<PathBuf>,
        /// Write the Markdown report here (stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Also write the matrix as JSON.
        #[arg(long)]
        json: Option<PathBuf>,
        /// Exit with status 1 when any parser fails a check.
        #[arg(long)]
        strict: bool,
    },
}

#[derive(Subcommand)]
enum PlanCommand {
    /// Print the plan format as a JSON Schema: what an AI is given to propose a plan.
    Schema,
    /// Write a plan with every plannable parser and analyzer, to cut down from.
    Init {
        /// Where to write the plan (stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Check a plan against this build: parsers, definitions and analyzers.
    Validate {
        /// The plan file.
        plan: PathBuf,
    },
    /// Make an Ed25519 examiner key: <OUT>.key (secret, mode 0600) and <OUT>.pub.
    Keygen {
        /// Path stem for the two files.
        #[arg(long)]
        out: PathBuf,
    },
    /// Approve a lock before it runs: sign its plan and lock digests, the engine and who
    /// proposed the plan (a DSSE approval). `plan run --approval` then refuses to run without it.
    Approve {
        /// The plan file the lock was made from.
        #[arg(long)]
        plan: PathBuf,
        /// The lock file to approve.
        #[arg(long)]
        lock: PathBuf,
        /// The approver's .key file.
        #[arg(long)]
        key: PathBuf,
        /// The plan was proposed by this model (default: proposed by a person).
        #[arg(long, requires = "prompt_file")]
        ai_model: Option<String>,
        /// The prompt the model was given; only its sha256 is approved.
        #[arg(long, requires = "ai_model")]
        prompt_file: Option<PathBuf>,
        /// The seal of the run whose findings this plan was proposed from.
        #[arg(long)]
        after: Option<PathBuf>,
        /// Where to write the approval.
        #[arg(long)]
        out: PathBuf,
    },
    /// Seal a locked run: sign the digests of its plan, lock and manifest (a DSSE envelope).
    /// Refuses a run whose outputs or digest chain do not hold together.
    Seal {
        /// The plan file the lock was made from.
        #[arg(long)]
        plan: PathBuf,
        /// The lock file the run ran.
        #[arg(long)]
        lock: PathBuf,
        /// The run's output directory (with manifest.json).
        #[arg(long)]
        run: PathBuf,
        /// The examiner's .key file.
        #[arg(long)]
        key: PathBuf,
        /// The plan was proposed by this model (default: proposed by a person).
        #[arg(long, requires = "prompt_file")]
        ai_model: Option<String>,
        /// The prompt the model was given; only its sha256 is sealed.
        #[arg(long, requires = "ai_model")]
        prompt_file: Option<PathBuf>,
        /// The seal of the run this plan follows from (chains the seals). A run gated on an
        /// approval is sealed after that approval, by default.
        #[arg(long)]
        after: Option<PathBuf>,
        /// Accept an engine built from uncommitted or unknown sources (development only: the
        /// seal does not name the code that ran, and it records the engine as dirty).
        #[arg(long)]
        allow_dirty_engine: bool,
        /// The evidence the run read: the lock is re-run over it, and nothing is signed unless
        /// that gives the run's manifest byte for byte (forensic-rs ADR-0007, amended).
        #[arg(long)]
        evidence: PathBuf,
        /// The approval the run was gated on (`plan approve`): the re-run goes through the same
        /// gate.
        #[arg(long)]
        approval: Option<PathBuf>,
        /// A trusted approver's .pub file (repeatable), for --approval.
        #[arg(long)]
        trust: Vec<PathBuf>,
        /// Scratch directory for the re-run (default: next to the seal). Never inside the
        /// evidence; the re-run works in its own new subdirectory there and removes only that.
        #[arg(long)]
        work_dir: Option<PathBuf>,
        /// Where to write the seal.
        #[arg(long)]
        out: PathBuf,
    },
    /// Add a reviewer's signature to a seal, after checking it seals exactly these files.
    Cosign {
        /// The seal file, updated in place.
        seal: PathBuf,
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        lock: PathBuf,
        #[arg(long)]
        run: PathBuf,
        /// The reviewer's .key file.
        #[arg(long)]
        key: PathBuf,
        /// Accept an engine built from uncommitted or unknown sources (development only: the
        /// seal does not name the code that ran, and it records the engine as dirty).
        #[arg(long)]
        allow_dirty_engine: bool,
        /// The evidence the run read: the lock is re-run over it, and nothing is signed unless
        /// that gives the run's manifest byte for byte (forensic-rs ADR-0007, amended).
        #[arg(long)]
        evidence: PathBuf,
        /// The approval the run was gated on (`plan approve`): the re-run goes through the same
        /// gate.
        #[arg(long)]
        approval: Option<PathBuf>,
        /// A trusted approver's .pub file (repeatable), for --approval.
        #[arg(long)]
        trust: Vec<PathBuf>,
        /// Scratch directory for the re-run (default: next to the seal). Never inside the
        /// evidence; the re-run works in its own new subdirectory there and removes only that.
        #[arg(long)]
        work_dir: Option<PathBuf>,
    },
    /// Verify a seal without AI or network: its signatures, the plan -> lock -> manifest chain,
    /// every output, and (with --evidence) a re-run of the lock compared byte for byte.
    Verify {
        /// The seal file.
        seal: PathBuf,
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        lock: PathBuf,
        /// The sealed run's output directory.
        #[arg(long)]
        run: PathBuf,
        /// A trusted examiner's .pub file (repeatable); approvers too.
        #[arg(long, required = true)]
        trust: Vec<PathBuf>,
        /// Accept an engine built from uncommitted or unknown sources (development only: the
        /// seal does not name the code that ran, and it records the engine as dirty).
        #[arg(long)]
        allow_dirty_engine: bool,
        /// The approval the run was gated on (`plan approve`).
        #[arg(long)]
        approval: Option<PathBuf>,
        /// Also re-run the lock over this evidence and compare manifests.
        #[arg(long)]
        evidence: Option<PathBuf>,
        /// Scratch directory for the re-run (default: <SEAL>.verify-work). Never inside the
        /// evidence; removed afterwards.
        #[arg(long)]
        work_dir: Option<PathBuf>,
    },
    /// Run a lock: refuse on any difference from the evidence or this build, then read only
    /// the locked files.
    Run {
        /// The lock file.
        lock: PathBuf,
        /// The evidence the lock was made from (folder or image).
        #[arg(long)]
        input: PathBuf,
        /// Output directory (created if missing).
        #[arg(long)]
        out: PathBuf,
        /// Scratch directory (default: <out>/.work). Never inside the evidence; removed
        /// afterwards.
        #[arg(long)]
        work_dir: Option<PathBuf>,
        /// Run only if this approval of the lock (`plan approve`) is signed by a trusted key;
        /// the manifest then names it.
        #[arg(long, requires = "trust")]
        approval: Option<PathBuf>,
        /// A trusted approver's .pub file (repeatable).
        #[arg(long, requires = "approval")]
        trust: Vec<PathBuf>,
        /// Exit with status 3 when anything was skipped, lost or left unread (`losses` in
        /// summary.json and manifest.json). The output is written either way.
        #[arg(long)]
        fail_on_loss: bool,
    },
    /// Resolve a plan against evidence into a lock: every input file with its sha256.
    Lock {
        /// The plan file.
        plan: PathBuf,
        /// A triage folder rooted at the system drive, or a raw / split-raw disk image.
        #[arg(long)]
        input: PathBuf,
        /// Where to write the lock.
        #[arg(long)]
        out: PathBuf,
        /// Host name to stamp on every record; locked with the plan.
        #[arg(long)]
        host: String,
        /// How the evidence was acquired; locked with the plan.
        #[arg(long, value_enum)]
        acquisition: Option<AcquisitionArg>,
        /// Scratch directory for the inventories (default: <out>.work). Never inside the
        /// evidence; removed afterwards.
        #[arg(long)]
        work_dir: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum CatalogCommand {
    /// One row per ForensicArtifacts definition: its format, the crate that reads it, the
    /// parser that covers it, and its status (parser / gap / unmapped).
    Kb {
        /// Only definitions with this status.
        #[arg(long, value_enum)]
        status: Option<StatusArg>,
        /// Only definitions that apply to this OS.
        #[arg(long, value_enum)]
        os: Option<OsArg>,
        /// Print only the counts line.
        #[arg(long)]
        summary: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum StatusArg {
    Parser,
    Gap,
    Unmapped,
}

impl From<StatusArg> for Status {
    fn from(s: StatusArg) -> Self {
        match s {
            StatusArg::Parser => Status::Parser,
            StatusArg::Gap => Status::Gap,
            StatusArg::Unmapped => Status::Unmapped,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum OsArg {
    Windows,
    Linux,
    Darwin,
    Esxi,
    Android,
    Ios,
}

impl From<OsArg> for Os {
    fn from(os: OsArg) -> Self {
        match os {
            OsArg::Windows => Os::Windows,
            OsArg::Linux => Os::Linux,
            OsArg::Darwin => Os::Darwin,
            OsArg::Esxi => Os::Esxi,
            OsArg::Android => Os::Android,
            OsArg::Ios => Os::Ios,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum AcquisitionArg {
    ImageRead,
    RemoteCollection,
    LiveApi,
    Memory,
}

impl AcquisitionArg {
    /// The name the command line uses for it (what a lock records).
    fn name(self) -> &'static str {
        match self {
            AcquisitionArg::ImageRead => "image-read",
            AcquisitionArg::RemoteCollection => "remote-collection",
            AcquisitionArg::LiveApi => "live-api",
            AcquisitionArg::Memory => "memory",
        }
    }
}

impl From<AcquisitionArg> for Acquisition {
    fn from(a: AcquisitionArg) -> Self {
        match a {
            AcquisitionArg::ImageRead => Acquisition::ImageRead,
            AcquisitionArg::RemoteCollection => Acquisition::RemoteCollection,
            AcquisitionArg::LiveApi => Acquisition::LiveApi,
            AcquisitionArg::Memory => Acquisition::Memory,
        }
    }
}

fn main() -> ExitCode {
    match real_main(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn real_main(cli: Cli) -> ForensicResult<ExitCode> {
    let catalog = Catalog::standard();
    match cli.command {
        Command::Catalog { what: None } => {
            for e in catalog.entries() {
                println!(
                    "{:<8} {:<22} {:<32} {}",
                    e.kind(),
                    e.crate_name,
                    e.name(),
                    e.detail()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Catalog {
            what:
                Some(CatalogCommand::Kb {
                    status,
                    os,
                    summary,
                }),
        } => {
            let mut report =
                KbReport::build(&catalog, &frnsc_artifacts::CATALOG).with_source(format!(
                    "{} @ {}",
                    frnsc_artifacts::KB_REPO,
                    frnsc_artifacts::KB_COMMIT
                ));
            if let Some(os) = os.map(Os::from) {
                report.rows.retain(|r| r.supports(os));
            }
            if let Some(status) = status.map(Status::from) {
                report.rows.retain(|r| r.status == status);
            }
            if summary {
                print!("{}", report.summary());
            } else {
                print!("{}", report.to_table());
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Run {
            input,
            out,
            host,
            acquisition,
            parallel,
            workers,
            work_dir,
            fail_on_loss,
            max_registry_keys,
            recover_deleted,
            replay_budget,
        } => {
            let catalog = match max_registry_keys {
                Some(max) => catalog.with_max_registry_keys(max as usize),
                None => catalog,
            };
            let catalog = if recover_deleted {
                catalog.with_deleted_recovery()
            } else {
                catalog
            };
            let catalog = match replay_budget {
                Some(mib) => catalog.with_replay_budget(mib),
                None => catalog,
            };
            let scratch = work_dir.clone().unwrap_or_else(|| out.join(".work"));
            if is_inside(&scratch, &input) {
                eprintln!(
                    "the work directory {} is inside the evidence {}: choose another",
                    scratch.display(),
                    input.display()
                );
                return Ok(ExitCode::FAILURE);
            }
            let ev = evidence::open(&input, &catalog, acquisition.map(Into::into))?;
            for u in &ev.unmounted {
                eprintln!("not mounted: {}: {}", u.label, u.reason);
            }
            if ev.sources.is_empty() {
                eprintln!("no source to run over");
                return Ok(ExitCode::FAILURE);
            }
            let summary = run::run(
                &ev,
                &catalog,
                &RunOptions {
                    out_dir: out.clone(),
                    work_dir,
                    host,
                    parallel,
                    workers,
                },
            )?;
            for s in &summary.sources {
                println!(
                    "{}: {} records, {} findings, {} errors, {} parsers run, {} skipped -> {}",
                    s.label,
                    s.records,
                    s.findings,
                    s.errors_total,
                    s.parsers_run.len(),
                    s.parsers_skipped.len(),
                    out.join(&s.dir).display()
                );
                if let Some(recovered) = s.recovered {
                    println!("  {recovered} deleted key(s) and value(s) in recovered.jsonl");
                }
                for database in &s.databases {
                    println!("  {}", database.console_line());
                }
                print_parser_gaps(s);
            }
            Ok(report_losses(&summary.losses, fail_on_loss))
        }
        Command::Plan { what } => plan_command(*what, &catalog),
        Command::Mcp {
            evidence,
            case_dir,
            host,
            acquisition,
            ai_model,
            trust,
        } => {
            warn_if_unsealable();
            if is_inside(&case_dir, &evidence) {
                eprintln!("the case directory must not be inside the evidence");
                return Ok(ExitCode::FAILURE);
            }
            frnsc_pipeline::mcp::serve(
                frnsc_pipeline::mcp::McpOptions {
                    evidence,
                    case_dir,
                    host,
                    acquisition: acquisition.map(Into::into),
                    ai_model,
                    trust,
                },
                catalog,
                std::io::stdin().lock(),
                Box::new(std::io::stdout()),
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Bench {
            evidence: paths,
            out,
            json,
            strict,
        } => {
            let mut corpora = fixtures::standard(&catalog);
            for path in &paths {
                let ev = evidence::open(path, &catalog, None)?;
                for u in &ev.unmounted {
                    eprintln!("not mounted: {}: {}", u.label, u.reason);
                }
                let resolver = std::sync::Arc::new(catalog.resolver(None));
                for s in &ev.sources {
                    corpora.push(Corpus {
                        name: format!("evidence:{}", s.label),
                        kind: CorpusKind::External,
                        sources: s.sources(&resolver),
                    });
                }
            }
            let matrix = readiness::benchmark(&catalog, &corpora);
            let md = matrix.to_markdown();
            match out {
                Some(p) => std::fs::write(&p, md)?,
                None => print!("{md}"),
            }
            if let Some(p) = json {
                let text = serde_json::to_string_pretty(&matrix)
                    .map_err(|e| ForensicError::other("bench", e.to_string()))?;
                std::fs::write(p, text + "\n")?;
            }
            let failing = matrix.parsers.iter().filter(|p| !p.ready()).count();
            eprintln!(
                "{} parsers, {failing} not pipeline-ready, {} crates without a parser factory",
                matrix.parsers.len(),
                matrix.gaps.len()
            );
            Ok(if strict && failing > 0 {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
    }
}

fn plan_command(what: PlanCommand, catalog: &Catalog) -> ForensicResult<ExitCode> {
    match what {
        PlanCommand::Schema => {
            let schema =
                Plan::schema().to_json_schema(forensic_rs::capabilities::BytesEncoding::Base16);
            let text = serde_json::to_string_pretty(&schema)
                .map_err(|e| ForensicError::other("plan", e.to_string()))?;
            println!("{text}");
            Ok(ExitCode::SUCCESS)
        }
        PlanCommand::Init { out } => {
            let text = Plan::init(catalog)?.to_json();
            match out {
                Some(path) => std::fs::write(path, text)?,
                None => print!("{text}"),
            }
            Ok(ExitCode::SUCCESS)
        }
        PlanCommand::Lock {
            plan,
            input,
            out,
            host,
            acquisition,
            work_dir,
        } => {
            warn_if_unsealable();
            let scratch = work_dir.unwrap_or_else(|| {
                let mut name = out.clone().into_os_string();
                name.push(".work");
                PathBuf::from(name)
            });
            if is_inside(&scratch, &input) || is_inside(&out, &input) {
                eprintln!("the lock and its work directory must not be inside the evidence");
                return Ok(ExitCode::FAILURE);
            }
            let plan = Plan::from_json(&std::fs::read_to_string(plan)?)?;
            let ev = evidence::open(&input, catalog, acquisition.map(Into::into))?;
            for u in &ev.unmounted {
                eprintln!("not mounted: {}: {}", u.label, u.reason);
            }
            if ev.sources.is_empty() {
                eprintln!("no source to lock");
                return Ok(ExitCode::FAILURE);
            }
            let lock = resolve::lock(
                &plan,
                &ev,
                catalog,
                &LockOptions {
                    host,
                    acquisition: acquisition.map(|a| a.name().to_string()),
                    work_dir: scratch,
                },
            )?;
            std::fs::write(&out, lock.to_json())?;
            for s in &lock.sources {
                let inputs = frnsc_pipeline::plan::lock::Lock::inputs_of(s);
                let bytes: u64 = inputs.iter().map(|i| i.size).sum();
                println!(
                    "{}: {} task(s), {} input file(s), {bytes} bytes hashed",
                    s.label,
                    s.tasks.len(),
                    inputs.len()
                );
            }
            println!("{} -> {}", lock.digest(), out.display());
            Ok(ExitCode::SUCCESS)
        }
        PlanCommand::Run {
            lock,
            input,
            out,
            work_dir,
            approval,
            trust,
            fail_on_loss,
        } => {
            warn_if_unsealable();
            let scratch = work_dir.clone().unwrap_or_else(|| out.join(".work"));
            if is_inside(&scratch, &input) || is_inside(&out, &input) {
                eprintln!("the output and work directories must not be inside the evidence");
                return Ok(ExitCode::FAILURE);
            }
            let bytes = std::fs::read(&lock)?;
            let lock_digest = frnsc_pipeline::digest::Sha256::of_reader(&mut bytes.as_slice())?;
            let lock_digest = format!("sha256:{}", lock_digest.to_hex());
            let approved = match approval {
                Some(path) => {
                    let trusted = read_trusted(&trust)?;
                    let approved = frnsc_pipeline::plan::execute::check_approval(
                        &bytes,
                        &std::fs::read(path)?,
                        &trusted,
                    )?;
                    println!("approved: {}", approved.digest);
                    Some(approved)
                }
                None => None,
            };
            let lock = Lock::from_json(&String::from_utf8_lossy(&bytes))?;
            let acquisition = match &lock.acquisition {
                Some(name) => Some(
                    AcquisitionArg::from_str(name, false)
                        .map_err(|e| ForensicError::other("plan", e))?
                        .into(),
                ),
                None => None,
            };
            let ev = evidence::open(&input, catalog, acquisition)?;
            let summary = frnsc_pipeline::plan::execute::run_lock(
                &lock,
                &lock_digest,
                approved.as_ref(),
                &ev,
                catalog,
                &RunOptions {
                    out_dir: out.clone(),
                    work_dir,
                    host: lock.host.clone(),
                    parallel: false,
                    workers: None,
                },
            )?;
            for s in &summary.sources {
                let denied = s.lock.as_ref().map_or(0, |l| l.denied_total);
                println!(
                    "{}: {} records, {} findings, {} errors, {} parsers run, {} skipped, {denied} \
                     open(s) outside the lock refused -> {}",
                    s.label,
                    s.records,
                    s.findings,
                    s.errors_total,
                    s.parsers_run.len(),
                    s.parsers_skipped.len(),
                    out.join(&s.dir).display()
                );
                print_parser_gaps(s);
                if let Some(lock) = &s.lock {
                    print_not_offered(&lock.not_offered);
                }
            }
            Ok(report_losses(&summary.losses, fail_on_loss))
        }
        PlanCommand::Keygen { out } => {
            let key = ExaminerKey::generate();
            let (secret, public) = key.write_files(&out).map_err(seal_error)?;
            println!(
                "{} -> {} (secret, keep it private), {}",
                key.key_id(),
                secret.display(),
                public.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        PlanCommand::Approve {
            plan,
            lock,
            key,
            ai_model,
            prompt_file,
            after,
            out,
        } => {
            let key = ExaminerKey::read(&key).map_err(seal_error)?;
            let proposer = proposer_from(ai_model, prompt_file)?;
            let after = match after {
                Some(path) => Some(frnsc_plan::digest::sha256_file(&path)?),
                None => None,
            };
            let (plan, lock) = (std::fs::read(plan)?, std::fs::read(lock)?);
            let files = frnsc_plan::approval::LockFiles {
                plan: &plan,
                lock: &lock,
            };
            let envelope =
                frnsc_plan::approval::approve(&files, proposer, after, &key).map_err(seal_error)?;
            let bytes = envelope.to_json().map_err(seal_error)?;
            std::fs::write(&out, &bytes)?;
            println!(
                "approved by {} -> {} ({})",
                key.key_id(),
                out.display(),
                frnsc_plan::digest::sha256(&bytes)
            );
            Ok(ExitCode::SUCCESS)
        }
        PlanCommand::Seal {
            plan,
            lock,
            run,
            key,
            ai_model,
            prompt_file,
            after,
            allow_dirty_engine,
            evidence: input,
            approval,
            trust,
            work_dir,
            out,
        } => {
            let key = ExaminerKey::read(&key).map_err(seal_error)?;
            let proposer = proposer_from(ai_model, prompt_file)?;
            let after = match after {
                Some(path) => Some(frnsc_plan::digest::sha256_file(&path)?),
                None => None,
            };
            let (plan, lock) = (std::fs::read(plan)?, std::fs::read(lock)?);
            let files = RunFiles {
                plan: &plan,
                lock: &lock,
                run_dir: &run,
                allow_dirty_engine,
            };
            let reproduction = reproduce(
                &lock,
                approval.as_deref(),
                &trust,
                &input,
                work_dir,
                &out,
                catalog,
            )?;
            let envelope = frnsc_plan::seal::seal(&files, proposer, after, &reproduction, &key)
                .map_err(seal_error)?;
            let bytes = envelope.to_json().map_err(seal_error)?;
            std::fs::write(&out, &bytes)?;
            println!(
                "reproduced and sealed by {} -> {} ({})",
                key.key_id(),
                out.display(),
                frnsc_plan::digest::sha256(&bytes)
            );
            Ok(ExitCode::SUCCESS)
        }
        PlanCommand::Cosign {
            seal,
            plan,
            lock,
            run,
            key,
            allow_dirty_engine,
            evidence: input,
            approval,
            trust,
            work_dir,
        } => {
            let key = ExaminerKey::read(&key).map_err(seal_error)?;
            let mut envelope = Envelope::from_json(&std::fs::read(&seal)?).map_err(seal_error)?;
            let (plan, lock) = (std::fs::read(plan)?, std::fs::read(lock)?);
            let files = RunFiles {
                plan: &plan,
                lock: &lock,
                run_dir: &run,
                allow_dirty_engine,
            };
            let reproduction = reproduce(
                &lock,
                approval.as_deref(),
                &trust,
                &input,
                work_dir,
                &seal,
                catalog,
            )?;
            frnsc_plan::seal::cosign(&mut envelope, &files, &reproduction, &key)
                .map_err(seal_error)?;
            std::fs::write(&seal, envelope.to_json().map_err(seal_error)?)?;
            println!(
                "reproduced and co-signed by {} -> {} ({} signature(s))",
                key.key_id(),
                seal.display(),
                envelope.signatures.len()
            );
            Ok(ExitCode::SUCCESS)
        }
        PlanCommand::Verify {
            seal,
            plan,
            lock,
            run,
            trust,
            allow_dirty_engine,
            approval,
            evidence: evidence_path,
            work_dir,
        } => {
            let trusted = read_trusted(&trust)?;
            let (seal_bytes, plan, lock) = (
                std::fs::read(&seal)?,
                std::fs::read(plan)?,
                std::fs::read(lock)?,
            );
            let approval = approval.map(std::fs::read).transpose()?;
            let files = RunFiles {
                plan: &plan,
                lock: &lock,
                run_dir: &run,
                allow_dirty_engine,
            };
            let mut report =
                frnsc_plan::verify::verify(&seal_bytes, &files, approval.as_deref(), &trusted);
            let reproducing = evidence_path.is_some();
            if let Some(input) = evidence_path {
                let (ev, scratch) = prepare_rerun(&lock, &input, work_dir, &seal, catalog)?;
                report.push(frnsc_pipeline::plan::execute::rerun_check(
                    &lock,
                    approval.as_deref(),
                    &trusted,
                    &run,
                    &ev,
                    catalog,
                    &scratch,
                ));
            }
            if let Some(s) = &report.statement {
                let proposer = match &s.proposer {
                    Proposer::Human => "a person".to_string(),
                    Proposer::Ai { model, prompt } => format!("{model} (prompt {prompt})"),
                };
                println!("seal of plan {} proposed by {proposer}", s.plan);
                if s.reproduced_at_seal() {
                    println!("the sealer re-ran the lock and got this manifest before signing");
                } else {
                    println!("seal_version 1: signed without a re-run at seal time");
                }
            }
            for c in &report.checks {
                println!(
                    "{} {:<10} {}",
                    if c.ok { "ok  " } else { "FAIL" },
                    c.name,
                    c.detail
                );
            }
            if report.passed() && reproducing {
                println!("REPRODUCED: the outputs are what this engine makes of this evidence");
                Ok(ExitCode::SUCCESS)
            } else if report.passed() {
                println!(
                    "INTEGRITY VERIFIED: the files are the ones sealed by a trusted key; the \
                     analysis was not reproduced here (add --evidence to re-run it)"
                );
                Ok(ExitCode::SUCCESS)
            } else {
                println!("NOT VERIFIED");
                Ok(ExitCode::FAILURE)
            }
        }
        PlanCommand::Validate { plan } => {
            let plan = Plan::from_json(&std::fs::read_to_string(plan)?)?;
            let problems = validate::validate(&plan, catalog, &frnsc_artifacts::CATALOG);
            for p in &problems {
                eprintln!("{p}");
            }
            if problems.is_empty() {
                println!(
                    "valid: {} task(s), {} analyzer(s), {}",
                    plan.tasks.len(),
                    plan.analyzers.len(),
                    plan.digest()
                );
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
    }
}

/// Who proposed a plan, from `--ai-model` and `--prompt-file` (only the prompt's sha256 is
/// kept).
fn proposer_from(
    ai_model: Option<String>,
    prompt_file: Option<PathBuf>,
) -> ForensicResult<Proposer> {
    Ok(match (ai_model, prompt_file) {
        (Some(model), Some(prompt)) => Proposer::Ai {
            model,
            prompt: frnsc_plan::digest::sha256_file(&prompt)?,
        },
        _ => Proposer::Human,
    })
}

fn read_trusted(paths: &[PathBuf]) -> ForensicResult<Vec<PublicKey>> {
    paths
        .iter()
        .map(|p| PublicKey::read(p))
        .collect::<Result<Vec<_>, _>>()
        .map_err(seal_error)
}

/// Says so on stderr when this engine was built from uncommitted or unknown sources: its locks
/// and runs work, but `plan seal` will refuse them (forensic-rs ADR-0006, amended).
fn warn_if_unsealable() {
    let problems = frnsc_pipeline::plan::lock::this_engine().uncommitted();
    if problems.is_empty() {
        return;
    }
    eprintln!("warning: this engine cannot seal its runs (rebuild from committed sources):");
    for problem in problems {
        eprintln!("  {problem}");
    }
}

/// Opens the evidence a lock is to be re-run over, and picks the re-run's work directory:
/// `work_dir`, or `<next_to>.verify-work`. Refuses a work directory inside the evidence.
fn prepare_rerun(
    lock: &[u8],
    input: &std::path::Path,
    work_dir: Option<PathBuf>,
    next_to: &std::path::Path,
    catalog: &Catalog,
) -> ForensicResult<(evidence::Evidence, PathBuf)> {
    let scratch = work_dir.unwrap_or_else(|| {
        let mut name = next_to.to_path_buf().into_os_string();
        name.push(".verify-work");
        PathBuf::from(name)
    });
    if is_inside(&scratch, input) {
        return Err(ForensicError::other(
            "plan",
            "the work directory must not be inside the evidence".to_string(),
        ));
    }
    let parsed = Lock::from_json(&String::from_utf8_lossy(lock))?;
    let acquisition = match &parsed.acquisition {
        Some(name) => Some(
            AcquisitionArg::from_str(name, false)
                .map_err(|e| ForensicError::other("plan", e))?
                .into(),
        ),
        None => None,
    };
    Ok((evidence::open(input, catalog, acquisition)?, scratch))
}

/// Re-runs `lock` over the evidence at `input` for `plan seal` and `plan cosign`: what the
/// signature will vouch the run reproduces (forensic-rs ADR-0007, amended).
fn reproduce(
    lock: &[u8],
    approval: Option<&std::path::Path>,
    trust: &[PathBuf],
    input: &std::path::Path,
    work_dir: Option<PathBuf>,
    next_to: &std::path::Path,
    catalog: &Catalog,
) -> ForensicResult<frnsc_plan::seal::Reproduction> {
    let approval = approval.map(std::fs::read).transpose()?;
    let trusted = read_trusted(trust)?;
    let (ev, scratch) = prepare_rerun(lock, input, work_dir, next_to, catalog)?;
    let manifest = frnsc_pipeline::plan::execute::rerun_manifest(
        lock,
        approval.as_deref(),
        &trusted,
        &ev,
        catalog,
        &scratch,
    )
    .map_err(|e| ForensicError::other("plan", format!("not signed: {e}")))?;
    Ok(frnsc_plan::seal::Reproduction::of_manifest(&manifest))
}

fn seal_error(e: frnsc_plan::SealError) -> ForensicError {
    ForensicError::other("seal", e.to_string())
}

/// Whether `path` is `root` or below it, comparing absolute paths (the deepest existing
/// ancestor is canonicalized, so a path not created yet still compares).
fn is_inside(path: &std::path::Path, root: &std::path::Path) -> bool {
    fn absolute(p: &std::path::Path) -> Option<PathBuf> {
        let mut existing = p;
        let mut rest = Vec::new();
        loop {
            if let Ok(canonical) = std::fs::canonicalize(existing) {
                return Some(
                    rest.iter()
                        .rev()
                        .fold(canonical, |acc, part| acc.join(part)),
                );
            }
            rest.push(existing.file_name()?.to_os_string());
            existing = existing.parent()?;
        }
    }
    match (absolute(path), absolute(root)) {
        (Some(path), Some(root)) => path.starts_with(root),
        _ => false,
    }
}

/// The status of a run with `--fail-on-loss` that lost something. Not 1 (the run failed) nor 2
/// (the arguments were wrong).
const EXIT_LOSS: u8 = 3;

/// Says what the run lost, if anything, and picks its exit status.
fn report_losses(losses: &frnsc_pipeline::run::Losses, fail_on_loss: bool) -> ExitCode {
    if losses.total == 0 {
        return ExitCode::SUCCESS;
    }
    eprintln!(
        "{} loss(es): {} at a limit, {} damage or left out; {} parser error(s), {} source error(s), {} hive(s) with unreadable cells, \
         {} dirty hive(s) without logs, {} database(s) not searched whole, {} inventory error(s), {} parser(s) without a catalog, {} part(s) not mounted",
        losses.total,
        losses.limits,
        losses.damage,
        losses.parser_errors,
        losses.source_errors,
        losses.registry_reads,
        losses.unreplayed_hives,
        losses.unsearched_databases,
        losses.inventory_errors,
        losses.parsers_without_catalog,
        losses.unmounted
    );
    if fail_on_loss {
        ExitCode::from(EXIT_LOSS)
    } else {
        ExitCode::SUCCESS
    }
}

/// How much of a source a locked run left out of what it offered its parsers, by format.
fn print_not_offered(left_out: &frnsc_pipeline::plan::fs::NotOffered) {
    if left_out.files == 0 {
        return;
    }
    let formats: Vec<String> = left_out
        .by_format
        .iter()
        .map(|(format, n)| format!("{format} {n}"))
        .collect();
    let formats = match formats.is_empty() {
        true => "none of a known format".to_string(),
        false => formats.join(", "),
    };
    println!(
        "  files outside the lock, not offered to the parsers ({}): {formats}",
        left_out.files
    );
}

/// The parsers of a source that failed to start or wrote nothing, one line each kind, so a run
/// that read nothing of an artifact says so (`summary.json` has each parser's counts).
fn print_parser_gaps(s: &frnsc_pipeline::run::SourceSummary) {
    if !s.parsers_failed.is_empty() {
        println!("  failed to start: {}", s.parsers_failed.join(", "));
    }
    if let Some(empty) = s.parsers_empty.as_ref().filter(|e| !e.is_empty()) {
        println!(
            "  ran with no record ({}): {}",
            empty.len(),
            empty.join(", ")
        );
    }
}
