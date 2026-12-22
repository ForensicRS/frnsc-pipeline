//! MCP forensic mode (forensic-rs ADR-0010), driven as a client would over JSON-RPC: catalog,
//! proposals (invalid, then valid and locked), the approval gate, a run, reading it back, and a
//! seal that verifies with the approval.

mod common;

use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};

use common::{collection, security_plan, TempDir};
use frnsc_pipeline::catalog::Catalog;
use frnsc_pipeline::mcp::{server, McpOptions};
use frnsc_plan::approval::{approve, LockFiles};
use frnsc_plan::keys::ExaminerKey;
use frnsc_plan::run::RunFiles;
use frnsc_plan::statement::Proposer;
use serde_json::{json, Value as Json};

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Buf {
    fn take(&self) -> Vec<Json> {
        let bytes = std::mem::take(&mut *self.0.lock().unwrap());
        String::from_utf8(bytes)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

struct Session {
    server: Arc<frnsc_mcp::Server>,
    out: Buf,
    next: u64,
}

impl Session {
    fn new(evidence: &Path, case: &Path, trust: &Path) -> Self {
        let out = Buf::default();
        let server = server(
            McpOptions {
                evidence: evidence.to_path_buf(),
                case_dir: case.to_path_buf(),
                host: "TEST-HOST".into(),
                acquisition: None,
                ai_model: "claude-opus-5-5".into(),
                trust: vec![trust.to_path_buf()],
            },
            Catalog::standard(),
            Box::new(out.clone()),
        )
        .unwrap();
        let mut s = Session {
            server,
            out,
            next: 0,
        };
        let init = s.request(
            "initialize",
            json!({"protocolVersion": "2025-06-18", "clientInfo": {"name": "test-client"}}),
        );
        assert!(init["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("only they can approve"));
        s
    }

    fn request(&mut self, method: &str, params: Json) -> Json {
        self.next += 1;
        self.server.handle(
            &json!({"jsonrpc": "2.0", "id": self.next, "method": method, "params": params}),
        );
        self.out.take().pop().unwrap()
    }

    /// A tool's structured result, or the JSON-RPC error.
    fn call(&mut self, tool: &str, args: Json) -> Result<Json, Json> {
        let r = self.request("tools/call", json!({"name": tool, "arguments": args}));
        match r.get("error") {
            Some(e) => Err(e.clone()),
            None => Ok(r["result"]["structuredContent"].clone()),
        }
    }
}

fn keys(dir: &Path) -> (ExaminerKey, ExaminerKey, std::path::PathBuf) {
    let approver = ExaminerKey::from_seed([4; 32]);
    let examiner = ExaminerKey::from_seed([9; 32]);
    let (_, public) = approver.write_files(&dir.join("approver")).unwrap();
    (approver, examiner, public)
}

/// What the examiner does in a terminal: approve proposal `id` with `key`.
fn approve_proposal(case: &Path, id: &str, key: &ExaminerKey) {
    let p = case.join("proposals").join(id);
    let (plan, lock, prompt) = (
        std::fs::read(p.join("plan.json")).unwrap(),
        std::fs::read(p.join("lock.json")).unwrap(),
        std::fs::read(p.join("prompt.txt")).unwrap(),
    );
    let envelope = approve(
        &LockFiles {
            plan: &plan,
            lock: &lock,
        },
        ai_proposer(&prompt),
        None,
        key,
    )
    .unwrap();
    std::fs::write(p.join("approval.json"), envelope.to_json().unwrap()).unwrap();
}

/// The Security and System logs, so the run has records to page through.
fn logs_plan() -> frnsc_pipeline::plan::model::Plan {
    let mut plan = security_plan();
    plan.tasks[0]
        .select
        .push(frnsc_pipeline::plan::model::Selector::Definition(
            "WindowsXMLEventLogSystem".into(),
        ));
    plan
}

fn ai_proposer(prompt: &[u8]) -> Proposer {
    Proposer::Ai {
        model: "claude-opus-5-5".into(),
        prompt: frnsc_plan::digest::sha256(prompt),
    }
}

#[test]
fn a_model_proposes_an_examiner_approves_and_the_run_is_read_back_and_sealed() {
    let (place, work) = (TempDir::new("mcp-e2e"), TempDir::new("mcp-e2e-work"));
    let c = collection(place.path(), &frnsc_winevt::fixtures::evtx_file("Security"));
    let case = work.path().join("case");
    let (approver, examiner, approver_pub) = keys(work.path());
    let mut s = Session::new(&c, &case, &approver_pub);

    let tools = s.request("tools/list", json!({}));
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "catalog",
            "findings",
            "proposal_status",
            "propose_plan",
            "records",
            "run_plan",
            "run_summary"
        ]
    );
    // The plan's schema is the tool's input schema.
    let propose = &tools["result"]["tools"][3];
    assert_eq!(
        propose["inputSchema"]["properties"]["plan"]["required"],
        json!(["analyzers", "plan_version", "tasks"])
    );

    let catalog = s.call("catalog", json!({})).unwrap();
    let evtx = catalog["parsers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["parser"] == "windows.evtx")
        .unwrap();
    assert!(evtx["definitions"]
        .as_array()
        .unwrap()
        .contains(&json!("WindowsXMLEventLogSecurity")));
    assert!(!catalog["not_plannable"].as_array().unwrap().is_empty());

    // An invalid plan is answered, not an error, so the model can fix it.
    let bad = s
        .call(
            "propose_plan",
            json!({"plan": {"plan_version": 1, "tasks": [{"parser": "no.such", "select": []}], "analyzers": []}, "prompt": "x"}),
        )
        .unwrap();
    assert_eq!(bad["valid"], json!(false));
    assert!(bad["problems"][0].as_str().unwrap().contains("no.such"));
    let no_prompt = s.call(
        "propose_plan",
        json!({"plan": serde_json::to_value(security_plan()).unwrap(), "prompt": " "}),
    );
    assert_eq!(
        no_prompt.unwrap_err()["data"]["kind"],
        json!("InvalidInput")
    );

    let prompt = "Find the logons on TEST-HOST";
    let p = s
        .call(
            "propose_plan",
            json!({"plan": serde_json::to_value(logs_plan()).unwrap(), "prompt": prompt}),
        )
        .unwrap();
    assert_eq!(p["valid"], json!(true), "{p}");
    assert_eq!(p["proposal"], json!("001"));
    assert_eq!(p["plan"], json!(logs_plan().digest()));
    let task = &p["sources"][0]["tasks"][0];
    assert_eq!(task["parser"], json!("windows.evtx"));
    assert_eq!(task["inputs"], json!(2));
    assert_eq!(p["sources"][0]["label"]["untrusted"], json!(true));
    let approve_cmd = p["approve_command"].as_str().unwrap();
    assert!(approve_cmd.starts_with("frnsc-pipeline plan approve --plan "));
    assert!(approve_cmd.contains("--ai-model claude-opus-5-5"));
    assert_eq!(
        std::fs::read_to_string(case.join("proposals/001/prompt.txt")).unwrap(),
        prompt
    );
    assert!(!case.join("proposals/001/.lock-work").exists());

    // Not approved yet: nothing runs.
    let err = s.call("run_plan", json!({"proposal": "001"})).unwrap_err();
    assert!(
        err["message"].as_str().unwrap().contains("not approved"),
        "{err}"
    );
    assert!(!case.join("runs/001").exists());
    let status = s.call("proposal_status", json!({"proposal": "1"})).unwrap();
    assert_eq!(status["approval"]["approved"], json!(false));

    approve_proposal(&case, "001", &approver);
    let status = s
        .call("proposal_status", json!({"proposal": "001"}))
        .unwrap();
    assert_eq!(status["approval"]["approved"], json!(true), "{status}");

    let run = s.call("run_plan", json!({"proposal": "001"})).unwrap();
    assert_eq!(run["run"], json!(true), "{run}");
    assert_eq!(run["reproducible"], json!(true));
    assert_eq!(run["sources"][0]["refused_opens"], json!(0));
    assert!(run["sources"][0]["not_offered"]["files"].is_u64(), "{run}");
    let records = run["sources"][0]["records"].as_u64().unwrap();
    assert!(records >= 2, "{records}");
    assert!(run["seal_command"].as_str().unwrap().contains("plan seal"));
    let again = s.call("run_plan", json!({"proposal": "001"})).unwrap_err();
    assert_eq!(again["data"]["kind"], json!("Conflict"));

    let summary = s.call("run_summary", json!({"run": "001"})).unwrap();
    assert_eq!(summary["manifest"], run["manifest"]);
    assert_eq!(summary["sources"][0]["records"], json!(records));
    assert_eq!(summary["sources"][0]["label"]["untrusted"], json!(true));
    assert_eq!(summary["losses"]["total"], run["losses"]["total"]);
    assert!(summary["losses"]["total"].is_u64(), "{summary}");
    assert!(
        summary["sources"][0]["losses"]["total"].is_u64(),
        "{summary}"
    );
    assert!(
        summary["sources"][0]["parsers_failed"].is_array(),
        "{summary}"
    );
    let findings = s.call("findings", json!({"run": "001"})).unwrap();
    assert!(findings["findings"].is_array());

    // Records: paged, wrapped, filterable.
    let page = s
        .call("records", json!({"run": "001", "limit": 1}))
        .unwrap();
    let first = page["records"].as_array().unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0]["record"]["untrusted"], json!(true));
    let cursor = page["next_cursor"].as_str().unwrap().to_string();
    assert_eq!(cursor, "0:1");
    let next = s
        .call(
            "records",
            json!({"run": "001", "limit": 1, "cursor": cursor}),
        )
        .unwrap();
    assert_eq!(next["records"][0]["cursor"], json!("0:1"));
    let everything = s
        .call("records", json!({"run": "001", "limit": 200}))
        .unwrap();
    assert_eq!(
        everything["records"].as_array().unwrap().len() as u64,
        records
    );
    assert_eq!(everything["next_cursor"], json!(null));
    let artifact = first[0]["artifact"].as_str().unwrap().to_string();
    let all = s
        .call(
            "records",
            json!({"run": "001", "artifact": artifact, "limit": 200}),
        )
        .unwrap();
    let n = all["records"].as_array().unwrap().len() as u64;
    assert!(n > 0 && n <= records);
    let none = s
        .call("records", json!({"run": "001", "artifact": "No::Such"}))
        .unwrap();
    assert_eq!(none["records"], json!([]));
    assert_eq!(none["next_cursor"], json!(null));
    if let Some(t) = first[0]["timestamp"].as_i64() {
        let at = s
            .call(
                "records",
                json!({"run": "001", "from": t, "to": t, "limit": 200}),
            )
            .unwrap();
        assert!(at["records"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["timestamp"] == json!(t)));
    }

    // The examiner seals the run; it verifies with the approval.
    let p1 = case.join("proposals/001");
    let (plan, lock, prompt_bytes) = (
        std::fs::read(p1.join("plan.json")).unwrap(),
        std::fs::read(p1.join("lock.json")).unwrap(),
        std::fs::read(p1.join("prompt.txt")).unwrap(),
    );
    let run_dir = case.join("runs/001");
    let files = RunFiles {
        plan: &plan,
        lock: &lock,
        run_dir: &run_dir,
        // Tests run on working trees: the engine may be dirty (frnsc-plan tests the refusal).
        allow_dirty_engine: true,
    };
    let reproduction = frnsc_plan::seal::Reproduction::of_manifest(
        &std::fs::read(run_dir.join(frnsc_pipeline::manifest::MANIFEST_FILE)).unwrap(),
    );
    let seal = frnsc_plan::seal::seal(
        &files,
        ai_proposer(&prompt_bytes),
        None,
        &reproduction,
        &examiner,
    )
    .unwrap()
    .to_json()
    .unwrap();
    let approval = std::fs::read(p1.join("approval.json")).unwrap();
    let report = frnsc_plan::verify::verify(
        &seal,
        &files,
        Some(&approval),
        &[approver.public(), examiner.public()],
    );
    assert!(report.passed(), "{report:?}");
    std::fs::write(case.join("runs/seal-001.json"), &seal).unwrap();

    // The next proposal follows the sealed run.
    let p2 = s
        .call(
            "propose_plan",
            json!({"plan": serde_json::to_value(security_plan()).unwrap(), "prompt": "next", "after_run": "001"}),
        )
        .unwrap();
    assert_eq!(p2["proposal"], json!("002"));
    assert!(p2["approve_command"]
        .as_str()
        .unwrap()
        .contains("seal-001.json"));

    let audit = std::fs::read_to_string(case.join("audit.jsonl")).unwrap();
    assert!(
        audit.contains(r#""tool":"run_plan""#) && audit.contains(r#""principal":"test-client""#)
    );
    assert!(!audit.contains("time"));
}

#[test]
fn approvals_by_other_keys_unsealed_runs_and_unknown_tools_are_refused() {
    let (place, work) = (TempDir::new("mcp-refuse"), TempDir::new("mcp-refuse-work"));
    let c = collection(place.path(), &frnsc_winevt::fixtures::evtx_file("Security"));
    let case = work.path().join("case");
    let (_, _, approver_pub) = keys(work.path());
    let mut s = Session::new(&c, &case, &approver_pub);
    let plan = serde_json::to_value(security_plan()).unwrap();

    let p = s
        .call("propose_plan", json!({"plan": plan, "prompt": "task"}))
        .unwrap();
    assert_eq!(p["proposal"], json!("001"));
    approve_proposal(&case, "001", &ExaminerKey::from_seed([5; 32]));
    let err = s.call("run_plan", json!({"proposal": "001"})).unwrap_err();
    assert!(
        err["message"]
            .as_str()
            .unwrap()
            .contains("no signature by a trusted key"),
        "{err}"
    );

    let unsealed = s
        .call(
            "propose_plan",
            json!({"plan": plan, "prompt": "task", "after_run": "001"}),
        )
        .unwrap();
    assert_eq!(unsealed["valid"], json!(false));

    for bad in ["../001", "0", "abc"] {
        let e = s.call("run_plan", json!({"proposal": bad})).unwrap_err();
        assert_eq!(e["data"]["kind"], json!("InvalidInput"), "{bad}");
    }
    let unknown = s.call("plan_seal", json!({})).unwrap_err();
    assert_eq!(unknown["message"], json!("capability not found"));
    let e = s.call("records", json!({"run": "001"})).unwrap_err();
    assert!(e["message"].as_str().unwrap().contains("has not run"));

    // A case directory inside the evidence is refused.
    let inside = server(
        McpOptions {
            evidence: c.clone(),
            case_dir: c.join("case"),
            host: "TEST-HOST".into(),
            acquisition: None,
            ai_model: "m".into(),
            trust: vec![approver_pub],
        },
        Catalog::standard(),
        Box::new(Buf::default()),
    );
    assert!(inside.is_err());
}
