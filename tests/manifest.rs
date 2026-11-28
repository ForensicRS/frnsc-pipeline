//! `manifest.json` reproduces: the same evidence gives the same manifest, wherever the evidence
//! sits on the examiner's disk, and different evidence gives different output hashes.

mod common;

use std::path::Path;

use common::TempDir;
use frnsc_pipeline::catalog::Catalog;
use frnsc_pipeline::evidence;
use frnsc_pipeline::manifest::MANIFEST_FILE;
use frnsc_pipeline::run::{run, RunOptions};

const SECURITY_LOG: &str = "Windows/System32/winevt/Logs/Security.evtx";

/// A collection folder `<root>/case/C` holding one Security log, returned as `<root>/case/C`.
fn collection(root: &Path, security_log: &[u8]) -> std::path::PathBuf {
    let c = root.join("case").join("C");
    let log = c.join(SECURITY_LOG);
    std::fs::create_dir_all(log.parent().unwrap()).unwrap();
    std::fs::write(&log, security_log).unwrap();
    // A second, unrelated file, so directory listing order matters.
    std::fs::write(c.join("Windows").join("notes.txt"), b"not evidence").unwrap();
    c
}

fn run_into(evidence_dir: &Path, out: &Path) -> serde_json::Value {
    let catalog = Catalog::standard();
    let ev = evidence::open(evidence_dir, &catalog, None).unwrap();
    run(
        &ev,
        &catalog,
        &RunOptions {
            out_dir: out.to_path_buf(),
            work_dir: None,
            host: "TEST-HOST".into(),
            parallel: false,
            workers: None,
        },
    )
    .unwrap();
    serde_json::from_slice(&std::fs::read(out.join(MANIFEST_FILE)).unwrap()).unwrap()
}

#[test]
fn same_evidence_in_two_places_gives_byte_identical_manifests() {
    let log = frnsc_winevt::fixtures::evtx_file("Security");
    let (place_a, place_b) = (
        TempDir::new("manifest-place-a"),
        TempDir::new("manifest-place-b"),
    );
    let (out_a, out_b) = (
        TempDir::new("manifest-out-a"),
        TempDir::new("manifest-out-b"),
    );
    let a = collection(place_a.path(), &log);
    let b = collection(place_b.path(), &log);

    let manifest = run_into(&a, out_a.path());
    run_into(&b, out_b.path());
    assert_eq!(
        std::fs::read(out_a.path().join(MANIFEST_FILE)).unwrap(),
        std::fs::read(out_b.path().join(MANIFEST_FILE)).unwrap(),
        "the manifest depends on where the evidence sits"
    );

    assert_eq!(manifest["reproducible"], true);
    // The run's scratch space is gone and is no output of it.
    assert!(!out_a.path().join(".work").exists());
    assert!(!manifest["outputs"]
        .as_object()
        .unwrap()
        .keys()
        .any(|k| k.contains(".work")));
    assert_eq!(manifest["kb_commit"], frnsc_artifacts::KB_COMMIT);
    let components = manifest["components"].as_array().unwrap();
    assert!(
        components.iter().any(|c| c["kind"] == "parser"
            && c["id"] == "windows.evtx"
            && c["version"].as_str().is_some_and(|v| !v.is_empty())),
        "windows.evtx missing from {components:?}"
    );
    assert!(components.iter().any(|c| c["kind"] == "format"));
    let outputs = manifest["outputs"].as_object().unwrap();
    assert!(outputs.contains_key("summary.json"));
    assert!(
        outputs.keys().any(|k| k.ends_with("/timeline.jsonl")),
        "{outputs:?}"
    );
    assert!(outputs
        .values()
        .all(|h| h.as_str().unwrap().starts_with("sha256:")));
    // The source was listed once, and the Security log is in that list.
    let inventory_name = outputs
        .keys()
        .find(|k| k.ends_with("/inventory.jsonl"))
        .expect("an inventory.jsonl per source");
    let inventory = std::fs::read_to_string(out_a.path().join(inventory_name)).unwrap();
    assert!(
        inventory.lines().any(|l| l.contains("Security.evtx")),
        "{inventory}"
    );

    // No host path anywhere in what was written.
    let place = place_a.path().to_string_lossy().into_owned();
    for name in outputs.keys() {
        let text = std::fs::read_to_string(out_a.path().join(name)).unwrap();
        assert!(!text.contains(&place), "{name} names the host path {place}");
    }
}

#[test]
fn different_evidence_gives_different_output_hashes() {
    let (place_a, place_b) = (
        TempDir::new("manifest-diff-a"),
        TempDir::new("manifest-diff-b"),
    );
    let (out_a, out_b) = (
        TempDir::new("manifest-diff-out-a"),
        TempDir::new("manifest-diff-out-b"),
    );
    let a = collection(
        place_a.path(),
        &frnsc_winevt::fixtures::evtx_file("Security"),
    );
    // Same path, different log content.
    let b = collection(place_b.path(), &frnsc_winevt::fixtures::evtx_file("System"));

    let ma = run_into(&a, out_a.path());
    let mb = run_into(&b, out_b.path());
    assert_eq!(ma["components"], mb["components"]);
    let timeline = |m: &serde_json::Value| {
        m["outputs"]
            .as_object()
            .unwrap()
            .iter()
            .find(|(k, _)| k.ends_with("/timeline.jsonl"))
            .map(|(_, v)| v.clone())
            .unwrap()
    };
    assert_ne!(timeline(&ma), timeline(&mb));
}
