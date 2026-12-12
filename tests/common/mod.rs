#![allow(dead_code)]

use std::path::{Path, PathBuf};

use frnsc_pipeline::catalog::Catalog;
use frnsc_pipeline::evidence;
use frnsc_pipeline::plan::lock::Lock;
use frnsc_pipeline::plan::model::{Plan, Selector, Task, PLAN_VERSION};
use frnsc_pipeline::plan::resolve::{lock, LockOptions};
use frnsc_pipeline::run::RunOptions;

/// A scratch directory removed on drop. Std only, to keep the dev-dependencies minimal.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("frnsc-pipeline-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub const LOGS: &str = "Windows/System32/winevt/Logs";

/// `<root>/case/C` with a Security and a System log and an unrelated text file.
pub fn collection(root: &Path, security: &[u8]) -> PathBuf {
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

pub fn security_plan() -> Plan {
    Plan {
        plan_version: PLAN_VERSION,
        tasks: vec![Task {
            parser: "windows.evtx".into(),
            select: vec![Selector::Definition("WindowsXMLEventLogSecurity".into())],
        }],
        analyzers: vec![],
    }
}

pub fn lock_of(plan: &Plan, evidence_dir: &Path, work: &Path) -> Lock {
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

pub fn run_lock_into(
    lock: &Lock,
    evidence_dir: &Path,
    out: &Path,
) -> frnsc_pipeline::run::RunSummary {
    let catalog = Catalog::standard();
    let ev = evidence::open(evidence_dir, &catalog, None).unwrap();
    frnsc_pipeline::plan::execute::run_lock(
        lock,
        &lock.digest(),
        None,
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

/// What a faithful re-run of the run in `run_dir` gives: its own manifest.
pub fn own_manifest(run_dir: &Path) -> frnsc_plan::seal::Reproduction {
    frnsc_plan::seal::Reproduction::of_manifest(
        &std::fs::read(run_dir.join(frnsc_pipeline::manifest::MANIFEST_FILE)).unwrap(),
    )
}
