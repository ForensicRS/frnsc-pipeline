//! A lost or incomplete input must be something a script can act on: a count in the summary and
//! the manifest, and an exit status.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::TempDir;
use frnsc_pipeline::catalog::Catalog;
use frnsc_pipeline::evidence;
use frnsc_pipeline::run::{run, RunOptions, RunSummary};

const PREFETCH: &str = "Windows/Prefetch";
const CONFIG: &str = "Windows/System32/config";

fn folder(root: &Path, files: &[(String, Vec<u8>)]) -> PathBuf {
    let c = root.join("C");
    std::fs::create_dir_all(c.join("Windows")).unwrap();
    std::fs::write(c.join("Windows/notes.txt"), b"not evidence").unwrap();
    for (name, bytes) in files {
        let path = c.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
    c
}

fn run_over(input: &Path, out: &Path, parallel: bool) -> RunSummary {
    let catalog = Catalog::standard();
    let ev = evidence::open(input, &catalog, None).unwrap();
    let opts = RunOptions {
        out_dir: out.to_path_buf(),
        work_dir: None,
        host: "TEST-HOST".into(),
        parallel,
        workers: Some(2),
    };
    run(&ev, &catalog, &opts).unwrap()
}

/// A `SYSTEM` hive whose root lists one subkey that reads and one past the end of the hive.
fn damaged_hive() -> Vec<u8> {
    const BIN: usize = 4096;
    const SLOT: usize = 128;
    let slot = |i: usize| (32 + SLOT * i) as u32;
    let key = |name: &str, subkeys: u32, list: u32| {
        let mut c = vec![0u8; 76];
        c[0..2].copy_from_slice(b"nk");
        c[2..4].copy_from_slice(&0x20u16.to_le_bytes()); // compressed (ASCII) name
        c[20..24].copy_from_slice(&subkeys.to_le_bytes());
        c[28..32].copy_from_slice(&list.to_le_bytes());
        for at in [16, 32, 40, 44, 48] {
            c[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        }
        c[72..74].copy_from_slice(&(name.len() as u16).to_le_bytes());
        c.extend_from_slice(name.as_bytes());
        c
    };
    let mut list = b"li".to_vec();
    list.extend_from_slice(&2u16.to_le_bytes());
    list.extend_from_slice(&slot(2).to_le_bytes());
    list.extend_from_slice(&0x7000_0000u32.to_le_bytes());

    let mut hbin = b"hbin".to_vec();
    hbin.extend_from_slice(&0u32.to_le_bytes());
    hbin.extend_from_slice(&(BIN as u32).to_le_bytes());
    hbin.extend_from_slice(&[0u8; 20]);
    for cell in [key("ROOT", 2, slot(1)), list, key("A", 0, u32::MAX)] {
        let start = hbin.len();
        hbin.extend_from_slice(&(-(SLOT as i32)).to_le_bytes());
        hbin.extend_from_slice(&cell);
        hbin.resize(start + SLOT, 0);
    }
    let free = BIN - hbin.len();
    hbin.extend_from_slice(&(free as i32).to_le_bytes());
    hbin.resize(BIN, 0);

    let mut raw = vec![0u8; 4096];
    raw[0..4].copy_from_slice(b"regf");
    raw[36..40].copy_from_slice(&slot(0).to_le_bytes());
    raw[40..44].copy_from_slice(&(BIN as u32).to_le_bytes());
    raw.extend_from_slice(&hbin);
    raw
}

#[test]
fn a_clean_collection_loses_nothing() {
    let dir = TempDir::new("loss-clean");
    let c = folder(dir.path(), &[]);
    let summary = run_over(&c, &dir.path().join("out"), false);
    assert_eq!(summary.losses.total, 0, "{:?}", summary.losses);
}

/// A dirty hive with no transaction logs beside it may hold older data than the machine had.
#[test]
fn a_dirty_hive_read_without_its_logs_is_a_loss() {
    let dir = TempDir::new("loss-dirty");
    let mut hive = damaged_hive();
    hive[4..8].copy_from_slice(&2u32.to_le_bytes());
    hive[8..12].copy_from_slice(&1u32.to_le_bytes());
    let c = folder(dir.path(), &[(format!("{CONFIG}/SYSTEM"), hive)]);
    let summary = run_over(&c, &dir.path().join("out"), false);
    assert_eq!(summary.losses.unreplayed_hives, 1, "{:?}", summary.losses);
}

#[test]
fn a_hive_that_cannot_be_opened_is_a_loss() {
    let dir = TempDir::new("loss-hive");
    let c = folder(dir.path(), &[(format!("{CONFIG}/SYSTEM"), vec![7u8; 8192])]);
    let out = dir.path().join("out");
    let summary = run_over(&c, &out, false);
    assert!(summary.losses.source_errors >= 1, "{:?}", summary.losses);
    assert!(summary.losses.total >= summary.losses.source_errors);
}

#[test]
fn a_damaged_hive_cell_is_a_loss_and_a_finding() {
    for parallel in [false, true] {
        let dir = TempDir::new("loss-cell");
        let c = folder(dir.path(), &[(format!("{CONFIG}/SYSTEM"), damaged_hive())]);
        let out = dir.path().join("out");
        let summary = run_over(&c, &out, parallel);
        assert_eq!(summary.losses.registry_reads, 1, "{:?}", summary.losses);
        assert_eq!(summary.losses.limits, 0, "{:?}", summary.losses);
        assert_eq!(summary.losses.damage, summary.losses.total);
        let findings =
            std::fs::read_to_string(out.join(&summary.sources[0].dir).join("findings.jsonl"))
                .unwrap();
        assert!(findings.contains("reading hive SYSTEM"), "{findings}");
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["losses"]["total"], summary.losses.total);
    }
}

/// A clean folder whose registry holds more `Run` subkeys than a cap of one allows.
fn capped_run(out: &Path, folder_root: &Path) -> RunSummary {
    use forensic_rs::utils::testing::TestingRegistry;
    let catalog = Catalog::standard().with_max_registry_keys(1);
    let mut ev = evidence::open(&folder(folder_root, &[]), &catalog, None).unwrap();
    let mut reg = TestingRegistry::empty();
    // Definitions expand user paths too: without the root they would fail for another reason.
    reg.add_key(r"HKU\S-1-5-18");
    for key in ["a", "b", "c"] {
        reg.add_key(&format!(
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\{key}"
        ));
    }
    ev.sources[0].registry = Some(std::sync::Arc::new(reg));
    let opts = RunOptions {
        out_dir: out.to_path_buf(),
        work_dir: None,
        host: "TEST-HOST".into(),
        parallel: false,
        workers: None,
    };
    run(&ev, &catalog, &opts).unwrap()
}

fn manifest_of(out: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap()
}

#[test]
fn a_registry_cap_is_said_in_the_output_and_recorded_in_the_manifest() {
    let dir = TempDir::new("loss-cap");
    let out = dir.path().join("out");
    let summary = capped_run(&out, dir.path());
    let errors = &summary.sources[0].errors;
    assert!(errors.iter().any(|e| e.contains("limit 1")), "{errors:?}");
    // A cap of ours is told apart from damage.
    assert!(summary.losses.limits >= 1, "{:?}", summary.losses);
    assert_eq!(summary.losses.damage, 0, "{:?}", summary.sources[0].errors);
    assert_eq!(summary.losses.total, summary.losses.limits);
    assert_eq!(manifest_of(&out)["max_registry_keys"], 1);
    // Manifests gained fields, so they no longer compare equal with older ones.
    assert_eq!(manifest_of(&out)["manifest_version"], 2);
}

#[test]
fn the_cap_flag_is_recorded_and_the_default_is_not() {
    let dir = TempDir::new("loss-cap-cli");
    let clean = folder(&dir.path().join("in"), &[]);
    let (code, text) = cli(
        &clean,
        &dir.path().join("o1"),
        &["--max-registry-keys", "5"],
    );
    assert_eq!(code, Some(0), "{text}");
    assert_eq!(manifest_of(&dir.path().join("o1"))["max_registry_keys"], 5);
    let (code, text) = cli(&clean, &dir.path().join("o2"), &[]);
    assert_eq!(code, Some(0), "{text}");
    assert!(manifest_of(&dir.path().join("o2"))["max_registry_keys"].is_null());
}

/// The binary with `args`: its exit status and everything it printed.
fn binary(args: &[&std::ffi::OsStr]) -> (Option<i32>, String) {
    let done = Command::new(env!("CARGO_BIN_EXE_frnsc-pipeline"))
        .args(args)
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&done.stdout).into_owned() + &String::from_utf8_lossy(&done.stderr);
    (done.status.code(), text)
}

#[test]
fn plan_run_takes_fail_on_loss_too() {
    let dir = TempDir::new("loss-plan");
    let plan = dir.path().join("plan.json");
    std::fs::write(
        &plan,
        serde_json::to_string(&common::security_plan()).unwrap(),
    )
    .unwrap();
    let locked_run = |name: &str, security: &[u8], flags: &[&str]| {
        let root = dir.path().join(name);
        let input = common::collection(&root, security);
        let (lock, out) = (root.join("lock.json"), root.join("out"));
        let (code, text) = binary(&[
            "plan".as_ref(),
            "lock".as_ref(),
            plan.as_os_str(),
            "--input".as_ref(),
            input.as_os_str(),
            "--out".as_ref(),
            lock.as_os_str(),
            "--host".as_ref(),
            "TEST-HOST".as_ref(),
        ]);
        assert_eq!(code, Some(0), "{text}");
        let mut args: Vec<&std::ffi::OsStr> = vec![
            "plan".as_ref(),
            "run".as_ref(),
            lock.as_os_str(),
            "--input".as_ref(),
            input.as_os_str(),
            "--out".as_ref(),
            out.as_os_str(),
        ];
        args.extend(flags.iter().map(std::ffi::OsStr::new));
        binary(&args)
    };
    let good = frnsc_winevt::fixtures::evtx_file("Security");
    let (code, text) = locked_run("clean", &good, &["--fail-on-loss"]);
    assert_eq!(code, Some(0), "{text}");
    // The plan takes only the Security log, so the System log was not offered to the parser. That
    // is what was asked for: counted, not lost.
    let summary: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("clean/out/summary.json")).unwrap())
            .unwrap();
    assert_eq!(summary["sources"][0]["lock"]["denied_total"], 0);
    assert_eq!(summary["sources"][0]["lock"]["not_offered"]["files"], 2);
    assert_eq!(summary["sources"][0]["errors_total"], 0);
    assert_eq!(summary["losses"]["total"], 0);
    let (code, text) = locked_run("bad", &[7u8; 8192], &["--fail-on-loss"]);
    assert_eq!(code, Some(3), "{text}");
    let (code, text) = locked_run("bad-without-flag", &[7u8; 8192], &[]);
    assert_eq!(code, Some(0), "{text}");
}

fn cli(input: &Path, out: &Path, flags: &[&str]) -> (Option<i32>, String) {
    let done = Command::new(env!("CARGO_BIN_EXE_frnsc-pipeline"))
        .args(["run", "--input"])
        .arg(input)
        .arg("--out")
        .arg(out)
        .args(["--host", "TEST-HOST"])
        .args(flags)
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&done.stdout).into_owned() + &String::from_utf8_lossy(&done.stderr);
    (done.status.code(), text)
}

#[test]
fn fail_on_loss_exits_3_only_when_something_was_lost() {
    let dir = TempDir::new("loss-exit");
    let clean = folder(&dir.path().join("clean"), &[]);
    let (code, text) = cli(&clean, &dir.path().join("o1"), &["--fail-on-loss"]);
    assert_eq!(code, Some(0), "{text}");

    let files: Vec<_> = (0..150)
        .map(|i| {
            (
                format!("{PREFETCH}/BAD{i:03}.EXE-0000ABCD.pf"),
                vec![7u8; 64],
            )
        })
        .collect();
    let bad = folder(&dir.path().join("bad"), &files);
    let (code, text) = cli(&bad, &dir.path().join("o2"), &[]);
    assert_eq!(
        code,
        Some(0),
        "without the flag the exit is unchanged: {text}"
    );
    // The console line counts every error, not the 100 kept in full.
    assert!(text.contains(" 150 errors"), "{text}");
    assert!(text.contains("150 loss"), "{text}");

    let (code, text) = cli(&bad, &dir.path().join("o3"), &["--fail-on-loss"]);
    assert_eq!(code, Some(3), "{text}");
}
