//! Sealing a locked run and verifying it, including the engine's re-run (forensic-rs ADR-0007).

mod common;

use common::{collection, lock_of, run_lock_into, security_plan, TempDir, LOGS};
use frnsc_pipeline::catalog::Catalog;
use frnsc_pipeline::evidence;
use frnsc_pipeline::plan::execute::rerun_check;
use frnsc_plan::keys::ExaminerKey;
use frnsc_plan::run::RunFiles;
use frnsc_plan::statement::Proposer;

#[test]
fn a_sealed_locked_run_verifies_and_reproduces_from_the_evidence() {
    let (place, work) = (TempDir::new("seal-e2e"), TempDir::new("seal-e2e-work"));
    let security = frnsc_winevt::fixtures::evtx_file("Security");
    let c = collection(place.path(), &security);
    let plan = security_plan();
    let lock = lock_of(&plan, &c, work.path());
    let (plan_bytes, lock_bytes) = (plan.to_json().into_bytes(), lock.to_json().into_bytes());
    let run = work.path().join("run");
    run_lock_into(&lock, &c, &run);

    let key = ExaminerKey::from_seed([9; 32]);
    let files = RunFiles {
        plan: &plan_bytes,
        lock: &lock_bytes,
        run_dir: &run,
        // Tests run on working trees: the engine may be dirty (frnsc-plan tests the refusal).
        allow_dirty_engine: true,
    };
    let seal = frnsc_plan::seal::seal(&files, Proposer::Human, None, &key)
        .unwrap()
        .to_json()
        .unwrap();
    let report = frnsc_plan::verify::verify(&seal, &files, None, &[key.public()]);
    assert!(report.passed(), "{report:?}");

    let catalog = Catalog::standard();
    let ev = evidence::open(&c, &catalog, None).unwrap();
    let rerun = rerun_check(
        &lock_bytes,
        None,
        &[],
        &run,
        &ev,
        &catalog,
        &work.path().join("verify"),
    );
    assert!(rerun.ok, "{rerun:?}");
    assert!(
        !work.path().join("verify").exists(),
        "the re-run's work directory is removed"
    );

    // The evidence changes after sealing: the re-run refuses, so verification fails.
    let mut tampered = security;
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    std::fs::write(c.join(LOGS).join("Security.evtx"), &tampered).unwrap();
    let ev = evidence::open(&c, &catalog, None).unwrap();
    let rerun = rerun_check(
        &lock_bytes,
        None,
        &[],
        &run,
        &ev,
        &catalog,
        &work.path().join("verify"),
    );
    assert!(!rerun.ok);
    assert!(
        rerun.detail.contains("Security.evtx changed"),
        "{}",
        rerun.detail
    );
}

#[test]
fn a_tampered_output_fails_verification_and_is_not_sealed() {
    let (place, work) = (
        TempDir::new("seal-tamper"),
        TempDir::new("seal-tamper-work"),
    );
    let c = collection(place.path(), &frnsc_winevt::fixtures::evtx_file("Security"));
    let plan = security_plan();
    let lock = lock_of(&plan, &c, work.path());
    let (plan_bytes, lock_bytes) = (plan.to_json().into_bytes(), lock.to_json().into_bytes());
    let run = work.path().join("run");
    let summary = run_lock_into(&lock, &c, &run);
    let key = ExaminerKey::from_seed([9; 32]);
    let files = RunFiles {
        plan: &plan_bytes,
        lock: &lock_bytes,
        run_dir: &run,
        // Tests run on working trees: the engine may be dirty (frnsc-plan tests the refusal).
        allow_dirty_engine: true,
    };
    let seal = frnsc_plan::seal::seal(&files, Proposer::Human, None, &key)
        .unwrap()
        .to_json()
        .unwrap();

    let timeline = run.join(&summary.sources[0].dir).join("timeline.jsonl");
    let mut bytes = std::fs::read(&timeline).unwrap();
    bytes[0] ^= 0x01;
    std::fs::write(&timeline, &bytes).unwrap();
    let report = frnsc_plan::verify::verify(&seal, &files, None, &[key.public()]);
    let failed: Vec<&str> = report
        .checks
        .iter()
        .filter(|c| !c.ok)
        .map(|c| c.name)
        .collect();
    assert_eq!(failed, ["outputs"], "{report:?}");
    assert!(frnsc_plan::seal::seal(&files, Proposer::Human, None, &key).is_err());
}
