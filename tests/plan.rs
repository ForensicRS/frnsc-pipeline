//! Plans and locks (forensic-rs ADR-0006): the same plan over the same evidence gives the same
//! lock wherever the evidence sits; a lock names exactly the files its tasks read.

mod common;

use std::path::{Path, PathBuf};

use common::TempDir;
use frnsc_pipeline::catalog::Catalog;
use frnsc_pipeline::evidence;
use frnsc_pipeline::manifest::MANIFEST_FILE;
use frnsc_pipeline::plan::lock::Lock;
use frnsc_pipeline::plan::model::{Plan, Selector, Task, PLAN_VERSION};
use frnsc_pipeline::plan::resolve::{lock, LockOptions};
use frnsc_pipeline::run::RunOptions;

const LOGS: &str = "Windows/System32/winevt/Logs";

/// `<root>/case/C` with a Security and a System log and an unrelated text file.
fn collection(root: &Path, security: &[u8]) -> PathBuf {
    let c = root.join("case").join("C");
    std::fs::create_dir_all(c.join(LOGS)).unwrap();
    std::fs::write(c.join(LOGS).join("Security.evtx"), security).unwrap();
    std::fs::write(
        c.join(LOGS).join("System.evtx"),
        frnsc_winevt::fixtures::evtx_file("System"),
    )
    .unwrap();
    std::fs::write(c.join("Windows").join("notes.txt"), b"not evidence").unwrap();
    c
}

fn security_plan() -> Plan {
    Plan {
        plan_version: PLAN_VERSION,
        tasks: vec![Task {
            parser: "windows.evtx".into(),
            select: vec![Selector::Definition("WindowsXMLEventLogSecurity".into())],
        }],
        analyzers: vec![],
    }
}

fn lock_of(plan: &Plan, evidence_dir: &Path, work: &Path) -> Lock {
    let catalog = Catalog::standard();
    let ev = evidence::open(evidence_dir, &catalog, None).unwrap();
    lock(
        plan,
        &ev,
        &catalog,
        &LockOptions {
            host: "TEST-HOST".into(),
            acquisition: None,
            work_dir: work.join("lock-work"),
        },
    )
    .unwrap()
}

#[test]
fn a_lock_names_only_the_selected_files_with_their_hashes() {
    let (place, work) = (TempDir::new("plan-names"), TempDir::new("plan-names-work"));
    let c = collection(place.path(), &frnsc_winevt::fixtures::evtx_file("Security"));
    let lock = lock_of(&security_plan(), &c, work.path());

    assert_eq!(lock.sources.len(), 1);
    let source = &lock.sources[0];
    assert!(source.backends.is_empty(), "no hive in this collection");
    assert_eq!(source.tasks.len(), 1);
    let task = &source.tasks[0];
    assert_eq!(task.parser, "windows.evtx");
    assert_eq!(task.inputs.len(), 1, "{:?}", task.inputs);
    let input = &task.inputs[0];
    assert_eq!(input.path, format!("{LOGS}/Security.evtx"));
    assert_eq!(
        input.definition.as_deref(),
        Some("WindowsXMLEventLogSecurity")
    );
    assert!(input.sha256.starts_with("sha256:"), "{}", input.sha256);
    assert!(task.unresolved.is_empty());
    assert_eq!(lock.plan, security_plan().digest());
    assert!(lock
        .components
        .iter()
        .any(|c| c.id.as_ref() == "windows.evtx"));
    // The work directory is removed; nothing names a host path.
    assert!(!work.path().join("lock-work").exists());
    let text = lock.to_json();
    assert!(!text.contains(place.path().to_str().unwrap()), "{text}");
    assert_eq!(Lock::from_json(&text).unwrap(), lock);
}

#[test]
fn the_same_evidence_in_two_places_gives_byte_identical_locks() {
    let security = frnsc_winevt::fixtures::evtx_file("Security");
    let (a, b) = (TempDir::new("plan-place-a"), TempDir::new("plan-place-b"));
    let work = TempDir::new("plan-place-work");
    let first = lock_of(
        &security_plan(),
        &collection(a.path(), &security),
        work.path(),
    );
    let again = lock_of(
        &security_plan(),
        &collection(a.path(), &security),
        work.path(),
    );
    let moved = lock_of(
        &security_plan(),
        &collection(b.path(), &security),
        work.path(),
    );
    assert_eq!(first.to_json(), again.to_json());
    assert_eq!(first.to_json(), moved.to_json());
}

#[test]
fn a_changed_input_changes_the_lock_and_an_unselected_file_does_not() {
    let security = frnsc_winevt::fixtures::evtx_file("Security");
    let (place, work) = (
        TempDir::new("plan-change"),
        TempDir::new("plan-change-work"),
    );
    let c = collection(place.path(), &security);
    let before = lock_of(&security_plan(), &c, work.path());

    // Same size, different content, in a file no task selects: the inventory (paths, sizes,
    // formats) and every input are unchanged.
    std::fs::write(c.join("Windows").join("notes.txt"), b"NOT EVIDENCE").unwrap();
    let unrelated = lock_of(&security_plan(), &c, work.path());
    assert_eq!(before.to_json(), unrelated.to_json());

    // One byte of the selected log: its hash changes, and nothing else does.
    let mut tampered = security.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    std::fs::write(c.join(LOGS).join("Security.evtx"), &tampered).unwrap();
    let after = lock_of(&security_plan(), &c, work.path());
    let (old, new) = (
        &before.sources[0].tasks[0].inputs[0],
        &after.sources[0].tasks[0].inputs[0],
    );
    assert_ne!(old.sha256, new.sha256);
    assert_eq!(old.size, new.size);
    assert_eq!(before.sources[0].inventory, after.sources[0].inventory);
}

#[test]
fn a_plan_that_does_not_validate_is_not_locked() {
    let (place, work) = (
        TempDir::new("plan-invalid"),
        TempDir::new("plan-invalid-work"),
    );
    let c = collection(place.path(), &frnsc_winevt::fixtures::evtx_file("Security"));
    let mut plan = security_plan();
    plan.tasks[0].parser = "no.such.parser".into();
    let catalog = Catalog::standard();
    let ev = evidence::open(&c, &catalog, None).unwrap();
    let err = lock(
        &plan,
        &ev,
        &catalog,
        &LockOptions {
            host: "TEST-HOST".into(),
            acquisition: None,
            work_dir: work.path().join("lock-work"),
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("no such parser"), "{err}");
}

fn run_lock_into(lock: &Lock, evidence_dir: &Path, out: &Path) -> frnsc_pipeline::run::RunSummary {
    let catalog = Catalog::standard();
    let ev = evidence::open(evidence_dir, &catalog, None).unwrap();
    frnsc_pipeline::plan::execute::run_lock(
        lock,
        &lock.digest(),
        &ev,
        &catalog,
        &RunOptions {
            out_dir: out.to_path_buf(),
            work_dir: None,
            host: lock.host.clone(),
            parallel: false,
            workers: None,
        },
    )
    .unwrap()
}

#[test]
fn a_locked_run_reproduces_and_names_its_plan_and_lock() {
    let (place, work) = (TempDir::new("plan-run"), TempDir::new("plan-run-work"));
    let (out_a, out_b) = (TempDir::new("plan-run-a"), TempDir::new("plan-run-b"));
    let c = collection(place.path(), &frnsc_winevt::fixtures::evtx_file("Security"));
    let lock = lock_of(&security_plan(), &c, work.path());

    let summary = run_lock_into(&lock, &c, out_a.path());
    run_lock_into(&lock, &c, out_b.path());
    let a = std::fs::read(out_a.path().join(MANIFEST_FILE)).unwrap();
    let b = std::fs::read(out_b.path().join(MANIFEST_FILE)).unwrap();
    assert_eq!(a, b, "two locked runs give byte-identical manifests");
    let manifest: serde_json::Value = serde_json::from_slice(&a).unwrap();
    assert_eq!(manifest["plan"], serde_json::json!(lock.plan));
    assert_eq!(manifest["lock"], serde_json::json!(lock.digest()));
    assert_eq!(manifest["reproducible"], serde_json::json!(true));
    assert!(
        !out_a.path().join(".work").exists(),
        "the work directory is removed"
    );

    let source = &summary.sources[0];
    assert_eq!(source.parsers_run, vec!["windows.evtx".to_string()]);
    assert!(source.records > 0);
    // The parser also tries the System log, which the plan left out: it exists, so the
    // refusal is counted and reported.
    let refused = source.lock.as_ref().unwrap();
    assert_eq!(refused.denied, vec![format!("{LOGS}/System.evtx")]);
    let findings =
        std::fs::read_to_string(out_a.path().join(&source.dir).join("findings.jsonl")).unwrap();
    assert!(findings.contains("ReadOutsideLock"), "{findings}");
}

#[test]
fn a_run_refuses_a_lock_whose_input_changed_and_writes_nothing() {
    let security = frnsc_winevt::fixtures::evtx_file("Security");
    let (place, work) = (
        TempDir::new("plan-tamper"),
        TempDir::new("plan-tamper-work"),
    );
    let c = collection(place.path(), &security);
    let lock = lock_of(&security_plan(), &c, work.path());

    let mut tampered = security;
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    std::fs::write(c.join(LOGS).join("Security.evtx"), &tampered).unwrap();

    let out = work.path().join("out");
    let catalog = Catalog::standard();
    let ev = evidence::open(&c, &catalog, None).unwrap();
    let err = frnsc_pipeline::plan::execute::run_lock(
        &lock,
        &lock.digest(),
        &ev,
        &catalog,
        &RunOptions {
            out_dir: out.clone(),
            work_dir: None,
            host: lock.host.clone(),
            parallel: false,
            workers: None,
        },
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("Security.evtx changed"), "{err}");
    assert!(err.contains("nothing was run"), "{err}");
    assert!(!out.exists(), "nothing is written");
}

#[test]
fn a_run_refuses_a_lock_for_another_host() {
    let (place, work) = (TempDir::new("plan-host"), TempDir::new("plan-host-work"));
    let c = collection(place.path(), &frnsc_winevt::fixtures::evtx_file("Security"));
    let lock = lock_of(&security_plan(), &c, work.path());
    let catalog = Catalog::standard();
    let ev = evidence::open(&c, &catalog, None).unwrap();
    let err = frnsc_pipeline::plan::execute::run_lock(
        &lock,
        &lock.digest(),
        &ev,
        &catalog,
        &RunOptions {
            out_dir: work.path().join("out"),
            work_dir: None,
            host: "OTHER-HOST".into(),
            parallel: false,
            workers: None,
        },
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("host"), "{err}");
}
