//! Plans and locks (forensic-rs ADR-0006): the same plan over the same evidence gives the same
//! lock wherever the evidence sits; a lock names exactly the files its tasks read.

mod common;

use common::{collection, lock_of, run_lock_into, security_plan, TempDir, LOGS};
use frnsc_pipeline::catalog::Catalog;
use frnsc_pipeline::evidence;
use frnsc_pipeline::manifest::MANIFEST_FILE;
use frnsc_pipeline::plan::lock::Lock;
use frnsc_pipeline::plan::resolve::{lock, LockOptions};
use frnsc_pipeline::run::RunOptions;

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
    // The parser also reads the System log, which the plan left out: it is not offered, only
    // counted, so nothing is refused.
    let outside = source.lock.as_ref().unwrap();
    assert_eq!(outside.denied_total, 0, "{:?}", outside.denied);
    assert_eq!(outside.not_offered.files, 2, "the System log and notes.txt");
    assert_eq!(outside.not_offered.by_format.values().sum::<u64>(), 1);
    let findings =
        std::fs::read_to_string(out_a.path().join(&source.dir).join("findings.jsonl")).unwrap();
    assert!(!findings.contains("ReadOutsideLock"), "{findings}");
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
        None,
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
        None,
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

#[cfg(unix)]
#[test]
fn a_symlink_out_of_the_collection_is_never_locked_or_read() {
    // A Security.evtx in the collection that links to a file of the examiner's machine: the
    // lock used to hash the host file as evidence, and the run would have parsed it.
    let (place, work) = (
        TempDir::new("plan-symlink"),
        TempDir::new("plan-symlink-work"),
    );
    let host_file = place.path().join("host-security.evtx");
    std::fs::write(&host_file, frnsc_winevt::fixtures::evtx_file("Security")).unwrap();
    let c = collection(place.path(), &frnsc_winevt::fixtures::evtx_file("Security"));
    let link = c.join(LOGS).join("Security.evtx");
    std::fs::remove_file(&link).unwrap();
    // Relative, climbing out of the collection: `../../../../../host-security.evtx`.
    let depth = link
        .parent()
        .unwrap()
        .strip_prefix(place.path())
        .unwrap()
        .components()
        .count();
    let target = format!("{}host-security.evtx", "../".repeat(depth));
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let catalog = Catalog::standard();
    let ev = evidence::open(&c, &catalog, None).unwrap();
    let outcome = lock(
        &security_plan(),
        &ev,
        &catalog,
        &LockOptions {
            host: "TEST-HOST".into(),
            acquisition: None,
            work_dir: work.path().join("lock-work"),
        },
    );
    match outcome {
        Err(e) => assert!(e.to_string().contains("leaves the evidence folder"), "{e}"),
        Ok(lock) => panic!(
            "the lock took a file from outside the collection: {}",
            lock.to_json()
        ),
    }

    // A plain run reads nothing through the link, and says why.
    let out = work.path().join("run");
    let summary = frnsc_pipeline::run::run(
        &ev,
        &catalog,
        &RunOptions {
            out_dir: out.clone(),
            work_dir: None,
            host: "TEST-HOST".into(),
            parallel: false,
            workers: None,
        },
    )
    .unwrap();
    let errors = serde_json::to_string(&summary.sources[0].errors).unwrap();
    assert!(errors.contains("leaves the evidence folder"), "{errors}");
    let findings =
        std::fs::read_to_string(out.join(&summary.sources[0].dir).join("findings.jsonl")).unwrap();
    assert!(
        findings.contains("leaves the evidence folder"),
        "{findings}"
    );
    let timeline =
        std::fs::read_to_string(out.join(&summary.sources[0].dir).join("timeline.jsonl")).unwrap();
    assert!(
        timeline.contains(r#""event.channel":"System""#),
        "the real log in the collection is read"
    );
    assert!(
        !timeline.contains(r#""event.channel":"Security""#),
        "the host log was parsed"
    );
}

/// An absolute link in a collection means the collected system's own path, as a chroot reads
/// it: it resolves inside the collection, never to the examiner's file of that name.
#[cfg(unix)]
#[test]
fn an_absolute_symlink_resolves_inside_the_collection_never_on_the_host() {
    use sha2::{Digest, Sha256};
    let (place, work) = (
        TempDir::new("plan-abs-symlink"),
        TempDir::new("plan-abs-symlink-work"),
    );
    let host_file = place.path().join("host-security.evtx");
    let host_bytes = frnsc_winevt::fixtures::evtx_file("Security");
    std::fs::write(&host_file, &host_bytes).unwrap();
    let host_hash = format!("{:x}", Sha256::digest(&host_bytes));
    let c = collection(place.path(), &frnsc_winevt::fixtures::evtx_file("Security"));
    let link = c.join(LOGS).join("Security.evtx");
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&host_file, &link).unwrap();

    let catalog = Catalog::standard();
    let ev = evidence::open(&c, &catalog, None).unwrap();
    if let Ok(lock) = lock(
        &security_plan(),
        &ev,
        &catalog,
        &LockOptions {
            host: "TEST-HOST".into(),
            acquisition: None,
            work_dir: work.path().join("lock-work"),
        },
    ) {
        assert!(
            !lock.to_json().contains(&host_hash),
            "the lock hashed the host file: {}",
            lock.to_json()
        );
    }
    let out = work.path().join("run");
    let summary = frnsc_pipeline::run::run(
        &ev,
        &catalog,
        &RunOptions {
            out_dir: out.clone(),
            work_dir: None,
            host: "TEST-HOST".into(),
            parallel: false,
            workers: None,
        },
    )
    .unwrap();
    let timeline =
        std::fs::read_to_string(out.join(&summary.sources[0].dir).join("timeline.jsonl")).unwrap();
    assert!(
        !timeline.contains(r#""event.channel":"Security""#),
        "the host log was parsed"
    );
}

#[test]
fn a_lock_runs_only_on_the_binary_and_build_that_made_it() {
    let (place, work) = (
        TempDir::new("plan-binary"),
        TempDir::new("plan-binary-work"),
    );
    let c = collection(place.path(), &frnsc_winevt::fixtures::evtx_file("Security"));
    let made = lock_of(&security_plan(), &c, work.path());
    let engine = &made.engine;
    assert!(
        engine
            .binary
            .as_deref()
            .is_some_and(|b| b.starts_with("sha256:")),
        "{engine:?}"
    );
    let build = engine.build.as_ref().expect("the engine names its build");
    assert!(build.rustc.starts_with("rustc "), "{build:?}");
    assert!(!build.target.is_empty() && !build.profile.is_empty());

    let catalog = Catalog::standard();
    let ev = evidence::open(&c, &catalog, None).unwrap();
    let run = |lock: &Lock, out: &str| {
        frnsc_pipeline::plan::execute::run_lock(
            lock,
            &lock.digest(),
            None,
            &ev,
            &catalog,
            &RunOptions {
                out_dir: work.path().join(out),
                work_dir: None,
                host: lock.host.clone(),
                parallel: false,
                workers: None,
            },
        )
    };
    let mut other_binary = made.clone();
    other_binary.engine.binary = Some(format!("sha256:{}", "0".repeat(64)));
    let error = run(&other_binary, "run-binary").unwrap_err().to_string();
    assert!(
        error.contains("a lock runs only on the binary that made it"),
        "{error}"
    );

    let mut other_rustc = made.clone();
    other_rustc.engine.build.as_mut().unwrap().rustc = "rustc 1.0.0 (a1b2c3 2015-05-15)".into();
    let error = run(&other_rustc, "run-rustc").unwrap_err().to_string();
    assert!(error.contains("rustc 1.0.0"), "{error}");

    run(&made, "run-same").unwrap();
}
