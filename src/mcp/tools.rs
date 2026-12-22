//! The forensic-mode tools.

use std::sync::Arc;

use forensic_rs::capabilities::{
    CapabilityError, CapabilityErrorKind, CapabilityResult, ForensicTool, InvocationContext,
    ProgressUpdate, ToolDescriptor, ToolHints, ValueSchema, ValueType,
};
use frnsc_mcp::envelope::{untrusted, UNTRUSTED_NOTE};
use frnsc_mcp::JsonTool;
use serde_json::{json, Value as Json};

use super::case::{acquisition_name, acquisition_of, invalid, parse_id, Case};
use super::read::{self, RecordFilter, MAX_LIMIT};
use crate::evidence;
use crate::kb;
use crate::plan::execute::{check_approval, run_lock};
use crate::plan::lock::Lock;
use crate::plan::model::Plan;
use crate::plan::resolve::{lock, LockOptions};
use crate::plan::validate;
use crate::run::RunOptions;

type Handler = frnsc_mcp::tool::Handler<Case>;

fn internal(message: impl Into<String>) -> CapabilityError {
    CapabilityError::new(CapabilityErrorKind::Internal, message)
}

fn io(e: std::io::Error) -> CapabilityError {
    internal(format!("case directory: {e}"))
}

fn arg_str<'a>(args: &'a Json, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Json::as_str)
}

fn proposal_of(args: &Json) -> CapabilityResult<String> {
    parse_id(
        arg_str(args, "proposal")
            .or_else(|| arg_str(args, "run"))
            .unwrap_or(""),
    )
}

fn limit_of(args: &Json, default: u64) -> CapabilityResult<u64> {
    match args.get("limit").and_then(Json::as_u64) {
        None => Ok(default),
        Some(0) => Err(invalid("limit is at least 1")),
        Some(n) => Ok(n.min(MAX_LIMIT)),
    }
}

/// The plannable parsers with their definitions, the others with why, and the analyzers.
fn catalog(case: &Case, _: &Json, _: &InvocationContext) -> CapabilityResult<Json> {
    let registry = case
        .catalog
        .parser_registry()
        .map_err(|_| internal("the parser registry could not be built"))?;
    let mut descriptors: Vec<_> = registry.descriptors().collect();
    descriptors.sort_by(|a, b| a.id.cmp(&b.id));
    let (mut parsers, mut other) = (Vec::new(), Vec::new());
    for d in descriptors {
        match validate::not_plannable(d) {
            Some(reason) => other.push(json!({"parser": d.id.as_ref(), "reason": reason})),
            None => parsers.push(json!({
                "parser": d.id.as_ref(),
                "version": d.version.as_ref(),
                "title": d.title.as_ref(),
                "description": d.description.as_ref(),
                "definitions": kb::artifact_requirements(d).collect::<Vec<_>>(),
            })),
        }
    }
    Ok(json!({
        "plan_version": crate::plan::model::PLAN_VERSION,
        "kb_commit": frnsc_artifacts::KB_COMMIT,
        "parsers": parsers,
        "not_plannable": other,
        "analyzers": validate::analyzer_names(),
    }))
}

/// Validates a plan and, when valid, locks it into a new proposal.
fn propose_plan(case: &Case, args: &Json, _: &InvocationContext) -> CapabilityResult<Json> {
    let prompt = arg_str(args, "prompt").unwrap_or("");
    if prompt.trim().is_empty() {
        return Err(invalid(
            "prompt is the task you were given, as you were given it; it is approved and sealed by its sha256",
        ));
    }
    let plan = match Plan::from_json(&args["plan"].to_string()) {
        Ok(plan) => plan,
        Err(e) => return Ok(json!({"valid": false, "problems": [e.to_string()]})),
    };
    let problems = validate::validate(&plan, &case.catalog, &frnsc_artifacts::CATALOG);
    if !problems.is_empty() {
        return Ok(json!({"valid": false, "problems": problems}));
    }
    let after = match arg_str(args, "after_run") {
        None => None,
        Some(run) => {
            let run = parse_id(run)?;
            if !case.seal_path(&run).is_file() {
                return Ok(json!({"valid": false, "problems": [format!(
                    "run {run} is not sealed yet: ask the examiner to seal it first (run_plan gave the command)"
                )]}));
            }
            Some(run)
        }
    };

    let _writing = case.writing.lock().unwrap_or_else(|p| p.into_inner());
    let id = case.next_proposal().map_err(|e| internal(e.to_string()))?;
    let dir = case.proposal_dir(&id);
    std::fs::create_dir_all(&dir).map_err(io)?;
    std::fs::write(dir.join("plan.json"), plan.to_json()).map_err(io)?;
    std::fs::write(dir.join("prompt.txt"), prompt).map_err(io)?;
    let locked = (|| {
        let ev = evidence::open(&case.evidence, &case.catalog, case.acquisition)?;
        lock(
            &plan,
            &ev,
            &case.catalog,
            &LockOptions {
                host: case.host.clone(),
                acquisition: case
                    .acquisition
                    .and_then(acquisition_name)
                    .map(String::from),
                work_dir: dir.join(".lock-work"),
            },
        )
    })();
    let locked = match locked {
        Ok(l) => l,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            return Ok(json!({"valid": true, "locked": false, "error": untrusted(e.to_string())}));
        }
    };
    let lock_bytes = locked.to_json();
    std::fs::write(dir.join("lock.json"), &lock_bytes).map_err(io)?;

    let sources: Vec<Json> = locked
        .sources
        .iter()
        .map(|s| {
            let tasks: Vec<Json> = s
                .tasks
                .iter()
                .map(|t| {
                    let bytes: u64 = t.inputs.iter().map(|i| i.size).sum();
                    json!({
                        "parser": t.parser,
                        "inputs": t.inputs.len(),
                        "bytes": bytes,
                        "companions": t.inputs.iter().filter(|i| i.companion_of.is_some()).count(),
                        "unresolved": t.unresolved,
                        "directories": untrusted(json!(t.directories)),
                    })
                })
                .collect();
            json!({"label": untrusted(s.label.clone()), "tasks": tasks})
        })
        .collect();
    Ok(json!({
        "valid": true,
        "locked": true,
        "proposal": id,
        "plan": plan.digest(),
        "lock": frnsc_plan::digest::sha256(lock_bytes.as_bytes()),
        "lock_file": dir.join("lock.json"),
        "sources": sources,
        "approve_command": case.approve_command(&id, after.as_deref()),
        "next": "Show the examiner this proposal. They review lock.json and, if they agree, run \
                 approve_command in their terminal with their own key. Then call run_plan.",
    }))
}

/// Whether a proposal is approved (by a trusted key, for exactly its lock), run and sealed.
fn proposal_status(case: &Case, args: &Json, _: &InvocationContext) -> CapabilityResult<Json> {
    let id = proposal_of(args)?;
    let dir = case.proposal_dir(&id);
    let lock_bytes = std::fs::read(dir.join("lock.json"))
        .map_err(|_| invalid(format!("there is no proposal {id}")))?;
    let approval = match std::fs::read(dir.join("approval.json")) {
        Err(_) => {
            json!({"approved": false, "why": "no approval yet: the examiner runs approve_command"})
        }
        Ok(bytes) => match check_approval(&lock_bytes, &bytes, &case.trusted) {
            Ok(a) => json!({"approved": true, "approval": a.digest}),
            Err(e) => json!({"approved": false, "why": e.to_string()}),
        },
    };
    let run = case.run_dir(&id);
    Ok(json!({
        "proposal": id,
        "approval": approval,
        "run": run.join("manifest.json").is_file(),
        "sealed": case.seal_path(&id).is_file(),
    }))
}

/// Runs an approved proposal's lock.
fn run_plan(case: &Case, args: &Json, cx: &InvocationContext) -> CapabilityResult<Json> {
    let id = proposal_of(args)?;
    let dir = case.proposal_dir(&id);
    let lock_bytes = std::fs::read(dir.join("lock.json"))
        .map_err(|_| invalid(format!("there is no proposal {id}")))?;
    let Ok(approval) = std::fs::read(dir.join("approval.json")) else {
        return Err(invalid(format!(
            "proposal {id} is not approved: the examiner reviews its lock and runs its \
             approve_command; nothing was run"
        )));
    };
    let approved = check_approval(&lock_bytes, &approval, &case.trusted)
        .map_err(|e| invalid(e.to_string()))?;

    let _writing = case.writing.lock().unwrap_or_else(|p| p.into_inner());
    let out = case.run_dir(&id);
    if out.exists() {
        return Err(CapabilityError::new(
            CapabilityErrorKind::Conflict,
            format!("proposal {id} has already run: read it with run_summary (a re-run gives the same bytes)"),
        ));
    }
    let lock = Lock::from_json(&String::from_utf8_lossy(&lock_bytes))
        .map_err(|_| internal("the proposal's lock.json does not parse"))?;
    let acquisition = match &lock.acquisition {
        None => None,
        Some(name) => Some(acquisition_of(name).ok_or_else(|| internal("unknown acquisition"))?),
    };
    cx.report_progress(
        ProgressUpdate::new(1)
            .with_total(2)
            .with_message(format!("running proposal {id}")),
    )?;
    let summary = (|| {
        let ev = evidence::open(&case.evidence, &case.catalog, acquisition)?;
        run_lock(
            &lock,
            &frnsc_plan::digest::sha256(&lock_bytes),
            Some(&approved),
            &ev,
            &case.catalog,
            &RunOptions {
                out_dir: out.clone(),
                work_dir: Some(case.dir.join("runs").join(format!(".work-{id}"))),
                host: lock.host.clone(),
                parallel: false,
                workers: None,
            },
        )
    })();
    let summary = match summary {
        Ok(s) => s,
        Err(e) => return Ok(json!({"run": false, "error": untrusted(e.to_string())})),
    };
    cx.report_progress(ProgressUpdate::new(2).with_total(2).with_message("done"))?;
    let (manifest, reproducible) = read::manifest_of(&out)?;
    let (seal_command, verify_command) = case.seal_commands(&id);
    let sources: Vec<Json> = summary
        .sources
        .iter()
        .enumerate()
        .map(|(index, s)| {
            json!({
                "source": index,
                "label": untrusted(s.label.clone()),
                "records": s.records,
                "findings": s.findings,
                "errors_total": s.errors_total,
                "losses": s.losses,
                "parsers_run": s.parsers_run.len(),
                "parsers_failed": s.parsers_failed,
                "parsers_empty": s.parsers_empty,
                "refused_opens": s.lock.as_ref().map_or(0, |l| l.denied_total),
                "not_offered": s.lock.as_ref().map(|l| &l.not_offered),
            })
        })
        .collect();
    Ok(json!({
        "run": true,
        "proposal": id,
        "approval": approved.digest,
        "manifest": manifest,
        "reproducible": reproducible,
        "losses": summary.losses,
        "sources": sources,
        "seal_command": seal_command,
        "verify_command": verify_command,
        "next": "Read the results with run_summary, findings and records. Ask the examiner to \
                 seal the run with seal_command before you propose a plan that follows from it.",
    }))
}

fn run_dir_of(case: &Case, args: &Json) -> CapabilityResult<std::path::PathBuf> {
    let id = proposal_of(args)?;
    let dir = case.run_dir(&id);
    if !dir.join("manifest.json").is_file() {
        return Err(invalid(format!("proposal {id} has not run")));
    }
    Ok(dir)
}

fn run_summary(case: &Case, args: &Json, _: &InvocationContext) -> CapabilityResult<Json> {
    read::run_summary(&run_dir_of(case, args)?)
}

fn findings(case: &Case, args: &Json, _: &InvocationContext) -> CapabilityResult<Json> {
    let dir = run_dir_of(case, args)?;
    let (manifest, _) = read::manifest_of(&dir)?;
    let mut page = read::findings(
        &dir,
        arg_str(args, "min_severity"),
        arg_str(args, "cursor"),
        limit_of(args, 50)?,
    )?;
    page["manifest"] = json!(manifest);
    Ok(page)
}

fn records(case: &Case, args: &Json, cx: &InvocationContext) -> CapabilityResult<Json> {
    let dir = run_dir_of(case, args)?;
    let (manifest, _) = read::manifest_of(&dir)?;
    let filter = RecordFilter {
        artifact: arg_str(args, "artifact").map(String::from),
        from: args.get("from").and_then(Json::as_i64),
        to: args.get("to").and_then(Json::as_i64),
        contains: arg_str(args, "contains").map(String::from),
    };
    frnsc_mcp::tool::check_cancel(cx)?;
    let mut page = read::records(&dir, &filter, arg_str(args, "cursor"), limit_of(args, 20)?)?;
    page["manifest"] = json!(manifest);
    Ok(page)
}

/// Every forensic-mode tool.
pub(crate) fn tools(case: Arc<Case>) -> Vec<Arc<dyn ForensicTool>> {
    let text = || ValueSchema::Type(ValueType::Text);
    let int = || ValueSchema::Type(ValueType::Integer);
    let obj = |props: Vec<(&str, ValueSchema)>, required: &[&str]| -> ValueSchema {
        let mut o = ValueSchema::object();
        for (k, v) in props {
            o = o.property(k, v);
        }
        for r in required {
            o = o.required(*r);
        }
        o.into()
    };
    let read_only = ToolHints {
        read_only: true,
        destructive: false,
        idempotent: true,
        opens_external_world: false,
    };
    let writes = ToolHints {
        read_only: false,
        destructive: false,
        idempotent: false,
        opens_external_world: false,
    };
    let proposal = || {
        (
            "proposal",
            text().description("A proposal id, as propose_plan returned it"),
        )
    };
    let run = || ("run", text().description("A proposal id whose run to read"));
    let page = || {
        vec![
            (
                "cursor",
                text().description("Where to continue: next_cursor of the previous answer"),
            ),
            ("limit", int().description("Items per answer (at most 200)")),
        ]
    };
    let mut findings_props = vec![
        run(),
        (
            "min_severity",
            text().description("Info, Low, Medium, High or Critical"),
        ),
    ];
    findings_props.extend(page());
    let mut records_props = vec![
        run(),
        (
            "artifact",
            text().description("Only records whose artifact.name is this, e.g. Windows::MFT"),
        ),
        (
            "from",
            int().description("Only records with @timestamp at or after this, in UTC seconds"),
        ),
        (
            "to",
            int().description("Only records with @timestamp at or before this, in UTC seconds"),
        ),
        (
            "contains",
            text()
                .description("Only records with a string value containing this, case-insensitive"),
        ),
    ];
    records_props.extend(page());
    let entries: Vec<(&str, &str, String, ValueSchema, ToolHints, Handler)> = vec![
        ("catalog", "Parsers and analyzers",
         "The plannable parsers, each with the ForensicArtifacts definitions a plan task may select for it, the parsers that cannot be planned yet, and the analyzers. Start here.".into(),
         obj(vec![], &[]), read_only, catalog),
        ("propose_plan", "Propose a plan",
         format!("Validate a plan (the schema is in `plan`) and, if valid, lock it against the evidence: the answer lists, per task, how many files it will read and which selected definitions found nothing. `prompt` is the task you were given, as given to you: the examiner approves and seals its sha256. `after_run` names the sealed run whose results this plan follows from. A person must approve the proposal before it can run. {UNTRUSTED_NOTE}"),
         obj(vec![
             ("plan", Plan::schema()),
             ("prompt", text().description("The task you were given")),
             ("after_run", text().description("The sealed run this plan follows from")),
         ], &["plan", "prompt"]), writes, propose_plan),
        ("proposal_status", "Proposal status",
         "Whether a proposal is approved (by a key the examiner trusts, for exactly its lock), has run, and is sealed.".into(),
         obj(vec![proposal()], &["proposal"]), read_only, proposal_status),
        ("run_plan", "Run an approved proposal",
         format!("Run an approved proposal's lock: the engine refuses any difference from the lock and reads only the locked files. Refuses a proposal without a trusted approval. Takes as long as the parsers need and cannot be cancelled once started. Returns counts, per source the files the plan left out and by format (`not_offered`: not examined, so no result says anything about them), and the examiner's seal command. {UNTRUSTED_NOTE}"),
         obj(vec![proposal()], &["proposal"]), writes, run_plan),
        ("run_summary", "Run summary",
         format!("Per source of a run: records, findings, errors by kind, the parsers run and skipped, opens the lock refused, and the files the plan left out, in total and by format (`not_offered`: not examined, so no result says anything about them). {UNTRUSTED_NOTE}"),
         obj(vec![run()], &["run"]), read_only, run_summary),
        ("findings", "Findings of a run",
         format!("The findings of a run (analyzers, integrity issues, parser errors), paged. {UNTRUSTED_NOTE}"),
         obj(findings_props, &["run"]), read_only, findings),
        ("records", "Records of a run",
         format!("Timeline records of a run, filtered and paged; each read streams the run's timeline. Long strings are cut. {UNTRUSTED_NOTE}"),
         obj(records_props, &["run"]), read_only, records),
    ];
    entries
        .into_iter()
        .map(|(id, title, description, input_schema, hints, handler)| {
            Arc::new(JsonTool::new(
                ToolDescriptor {
                    id: id.into(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    title: title.into(),
                    description,
                    input_schema,
                    output_schema: None,
                    hints,
                },
                case.clone(),
                handler,
            )) as Arc<dyn ForensicTool>
        })
        .collect()
}
