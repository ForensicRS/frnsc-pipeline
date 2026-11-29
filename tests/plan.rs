//! Plans and locks (forensic-rs ADR-0006): the same plan over the same evidence gives the same
//! lock wherever the evidence sits; a lock names exactly the files its tasks read.

mod common;

use std::path::{Path, PathBuf};

use common::TempDir;
use frnsc_pipeline::catalog::Catalog;
use frnsc_pipeline::evidence;
use frnsc_pipeline::plan::lock::Lock;
use frnsc_pipeline::plan::model::{Plan, Selector, Task, PLAN_VERSION};
use frnsc_pipeline::plan::resolve::{lock, LockOptions};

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
