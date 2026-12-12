//! Approving a lock before it runs (forensic-rs ADR-0009): the gate, the manifest naming the
//! approval, the seal chained after it, and verification with the engine's re-run.

mod common;

use std::path::Path;

use common::{collection, lock_of, security_plan, TempDir};
use frnsc_pipeline::catalog::Catalog;
use frnsc_pipeline::evidence;
use frnsc_pipeline::plan::execute::{check_approval, rerun_check, run_lock, Approved};
use frnsc_pipeline::plan::lock::Lock;
use frnsc_pipeline::run::RunOptions;
use frnsc_plan::approval::{approve, LockFiles};
use frnsc_plan::keys::ExaminerKey;
use frnsc_plan::run::RunFiles;
use frnsc_plan::statement::Proposer;

fn ai() -> Proposer {
    Proposer::Ai {
        model: "claude-opus-5-5".into(),
        prompt: frnsc_plan::digest::sha256(b"find the logons"),
    }
}

fn gated_run(
    lock: &Lock,
    approved: Option<&Approved>,
    c: &Path,
    out: &Path,
) -> forensic_rs::prelude::ForensicResult<frnsc_pipeline::run::RunSummary> {
    let catalog = Catalog::standard();
    let ev = evidence::open(c, &catalog, None).unwrap();
    run_lock(
        lock,
        &lock.digest(),
        approved,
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
}

fn manifest_of(run: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(run.join("manifest.json")).unwrap()).unwrap()
}

#[test]
fn an_approved_lock_runs_is_sealed_after_its_approval_and_verifies_with_a_rerun() {
    let (place, work) = (
        TempDir::new("approval-e2e"),
        TempDir::new("approval-e2e-work"),
    );
    let c = collection(place.path(), &frnsc_winevt::fixtures::evtx_file("Security"));
    let plan = security_plan();
    let lock = lock_of(&plan, &c, work.path());
    let (plan_bytes, lock_bytes) = (plan.to_json().into_bytes(), lock.to_json().into_bytes());
    let (approver, examiner) = (
        ExaminerKey::from_seed([4; 32]),
        ExaminerKey::from_seed([9; 32]),
    );
    let trusted = [approver.public(), examiner.public()];

    let approval = approve(
        &LockFiles {
            plan: &plan_bytes,
            lock: &lock_bytes,
        },
        ai(),
        None,
        &approver,
    )
    .unwrap()
    .to_json()
    .unwrap();
    let approved = check_approval(&lock_bytes, &approval, &[approver.public()]).unwrap();

    // The gated run names the approval; an ungated run of the same lock does not, and is
    // otherwise the same.
    let (gated, plain) = (work.path().join("gated"), work.path().join("plain"));
    gated_run(&lock, Some(&approved), &c, &gated).unwrap();
    gated_run(&lock, None, &c, &plain).unwrap();
    let (m_gated, mut m_plain) = (manifest_of(&gated), manifest_of(&plain));
    assert_eq!(m_gated["approval"], approved.digest.as_str());
    assert!(m_plain.get("approval").is_none());
    m_plain["approval"] = m_gated["approval"].clone();
    assert_eq!(m_gated, m_plain);

    let files = RunFiles {
        plan: &plan_bytes,
        lock: &lock_bytes,
        run_dir: &gated,
        // Tests run on working trees: the engine may be dirty (frnsc-plan tests the refusal).
        allow_dirty_engine: true,
    };
    let seal = frnsc_plan::seal::seal(&files, ai(), None, &common::own_manifest(&gated), &examiner)
        .unwrap()
        .to_json()
        .unwrap();
    let report = frnsc_plan::verify::verify(&seal, &files, Some(&approval), &trusted);
    assert!(report.passed(), "{report:?}");
    assert_eq!(
        report.statement.unwrap().after.as_deref(),
        Some(approved.digest.as_str())
    );

    let catalog = Catalog::standard();
    let ev = evidence::open(&c, &catalog, None).unwrap();
    let rerun = rerun_check(
        &lock_bytes,
        Some(&approval),
        &trusted,
        &gated,
        &ev,
        &catalog,
        &work.path().join("verify"),
    );
    assert!(rerun.ok, "{rerun:?}");

    // Without the approval, the claimed gate is unchecked and the re-run differs.
    let report = frnsc_plan::verify::verify(&seal, &files, None, &trusted);
    let failed: Vec<_> = report
        .checks
        .iter()
        .filter(|c| !c.ok)
        .map(|c| c.name)
        .collect();
    assert_eq!(failed, ["approval"], "{report:?}");
    let rerun = rerun_check(
        &lock_bytes,
        None,
        &trusted,
        &gated,
        &ev,
        &catalog,
        &work.path().join("verify"),
    );
    assert!(!rerun.ok);
}

#[test]
fn the_gate_refuses_an_untrusted_approval_or_one_of_another_lock_before_reading() {
    let (place, work) = (
        TempDir::new("approval-gate"),
        TempDir::new("approval-gate-work"),
    );
    let c = collection(place.path(), &frnsc_winevt::fixtures::evtx_file("Security"));
    let plan = security_plan();
    let lock = lock_of(&plan, &c, work.path());
    let (plan_bytes, lock_bytes) = (plan.to_json().into_bytes(), lock.to_json().into_bytes());
    let (approver, stranger) = (
        ExaminerKey::from_seed([4; 32]),
        ExaminerKey::from_seed([5; 32]),
    );
    let approval = approve(
        &LockFiles {
            plan: &plan_bytes,
            lock: &lock_bytes,
        },
        Proposer::Human,
        None,
        &approver,
    )
    .unwrap()
    .to_json()
    .unwrap();

    let err = check_approval(&lock_bytes, &approval, &[stranger.public()])
        .unwrap_err()
        .to_string();
    assert!(err.contains("no signature by a trusted key"), "{err}");
    assert!(err.contains("nothing was run"), "{err}");

    // A lock for another host: same plan, different lock bytes.
    let mut other = lock.clone();
    other.host = "OTHER-HOST".into();
    let other_bytes = other.to_json().into_bytes();
    let err = check_approval(&other_bytes, &approval, &[approver.public()])
        .unwrap_err()
        .to_string();
    assert!(err.contains("it approves lock"), "{err}");

    // An approval passed to a run of another lock is refused there too, and nothing is written.
    let approved = check_approval(&lock_bytes, &approval, &[approver.public()]).unwrap();
    let out = work.path().join("out");
    let err = gated_run(&other, Some(&approved), &c, &out)
        .unwrap_err()
        .to_string();
    assert!(err.contains("approval: it approves lock"), "{err}");
    assert!(!out.exists(), "nothing is written");
}
