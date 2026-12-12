//! Sealing a locked run and verifying it, including the engine's re-run (forensic-rs ADR-0007).

mod common;

use common::{collection, lock_of, own_manifest, run_lock_into, security_plan, TempDir, LOGS};
use frnsc_pipeline::catalog::Catalog;
use frnsc_pipeline::evidence;
use frnsc_pipeline::plan::execute::{rerun_check, rerun_manifest};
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
    let catalog = Catalog::standard();
    let ev = evidence::open(&c, &catalog, None).unwrap();
    // The seal is signed only once a re-run over the evidence gives the run's manifest.
    let again = rerun_manifest(
        &lock_bytes,
        None,
        &[],
        &ev,
        &catalog,
        &work.path().join("seal"),
    )
    .unwrap();
    let reproduction = frnsc_plan::seal::Reproduction::of_manifest(&again);
    let seal = frnsc_plan::seal::seal(&files, Proposer::Human, None, &reproduction, &key)
        .unwrap()
        .to_json()
        .unwrap();
    let report = frnsc_plan::verify::verify(&seal, &files, None, &[key.public()]);
    assert!(report.passed(), "{report:?}");
    assert!(report.statement.as_ref().unwrap().reproduced_at_seal());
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
fn the_re_run_never_deletes_what_was_in_its_work_directory() {
    // `plan verify --evidence case/ev --work-dir case` used to finish with
    // `remove_dir_all(case)`: the evidence, the run and the lock were deleted with it.
    let (place, work) = (TempDir::new("seal-wd"), TempDir::new("seal-wd-work"));
    let security = frnsc_winevt::fixtures::evtx_file("Security");
    let c = collection(place.path(), &security);
    let plan = security_plan();
    let lock = lock_of(&plan, &c, work.path());
    let lock_bytes = lock.to_json().into_bytes();
    let run = work.path().join("run");
    run_lock_into(&lock, &c, &run);
    let catalog = Catalog::standard();
    let ev = evidence::open(&c, &catalog, None).unwrap();

    // The evidence's parent as the work directory, and the run's parent too.
    for work_dir in [place.path(), work.path()] {
        let rerun = rerun_check(&lock_bytes, None, &[], &run, &ev, &catalog, work_dir);
        assert!(rerun.ok, "{rerun:?}");
        assert_eq!(
            std::fs::read(c.join(LOGS).join("Security.evtx")).unwrap(),
            security,
            "the evidence survives"
        );
        assert!(
            run.join("manifest.json").exists(),
            "the sealed run survives"
        );
        let left: Vec<_> = std::fs::read_dir(work_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("verify-"))
            .collect();
        assert!(
            left.is_empty(),
            "the re-run removes its own subdirectory: {left:?}"
        );
    }

    // A subdirectory left by an earlier verify of this process is not reused, nor deleted.
    let stale = work.path().join(format!("verify-{}", std::process::id()));
    std::fs::create_dir(&stale).unwrap();
    std::fs::write(stale.join("keep"), b"x").unwrap();
    let rerun = rerun_check(&lock_bytes, None, &[], &run, &ev, &catalog, work.path());
    assert!(!rerun.ok);
    assert!(
        rerun.detail.contains("never reused or deleted"),
        "{}",
        rerun.detail
    );
    assert!(stale.join("keep").exists());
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
    let seal = frnsc_plan::seal::seal(&files, Proposer::Human, None, &own_manifest(&run), &key)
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
    assert!(
        frnsc_plan::seal::seal(&files, Proposer::Human, None, &own_manifest(&run), &key).is_err()
    );
}
