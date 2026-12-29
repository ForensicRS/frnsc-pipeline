//! Deleted registry keys and values: carved only when asked for, and never mixed with live records.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::TempDir;
use frnsc_pipeline::catalog::Catalog;
use frnsc_pipeline::evidence;
use frnsc_pipeline::run::{run, RunOptions, RunSummary};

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

/// A `SYSTEM` hive with one live subkey, and a freed key and value beside it.
fn hive_with_deleted() -> Vec<u8> {
    const BIN: usize = 4096;
    const SLOT: usize = 128;
    let slot = |i: usize| (32 + SLOT * i) as u32;
    let key = |name: &str, subkeys: u32, list: u32, parent: u32| {
        let mut c = vec![0u8; 76];
        c[0..2].copy_from_slice(b"nk");
        c[2..4].copy_from_slice(&0x20u16.to_le_bytes());
        c[4..12].copy_from_slice(&133_800_000_000_000_000u64.to_le_bytes());
        for at in [32, 40, 44, 48] {
            c[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        }
        c[16..20].copy_from_slice(&parent.to_le_bytes());
        c[20..24].copy_from_slice(&subkeys.to_le_bytes());
        c[28..32].copy_from_slice(&list.to_le_bytes());
        c[72..74].copy_from_slice(&(name.len() as u16).to_le_bytes());
        c.extend_from_slice(name.as_bytes());
        c
    };
    let mut list = b"li".to_vec();
    list.extend_from_slice(&1u16.to_le_bytes());
    list.extend_from_slice(&slot(2).to_le_bytes());
    // A DWORD value named `n`, its data held in the value cell.
    let mut value = b"vk".to_vec();
    value.extend_from_slice(&1u16.to_le_bytes());
    for v in [0x8000_0004u32, 7, 4] {
        value.extend_from_slice(&v.to_le_bytes());
    }
    value.extend_from_slice(&1u16.to_le_bytes());
    value.extend_from_slice(&0u16.to_le_bytes());
    value.push(b'n');

    let mut hbin = b"hbin".to_vec();
    hbin.extend_from_slice(&0u32.to_le_bytes());
    hbin.extend_from_slice(&(BIN as u32).to_le_bytes());
    hbin.extend_from_slice(&[0u8; 20]);
    let allocated = -(SLOT as i32);
    let freed = SLOT as i32;
    for (size, cell) in [
        (allocated, key("ROOT", 1, slot(1), u32::MAX)),
        (allocated, list),
        (allocated, key("A", 0, u32::MAX, slot(0))),
        (freed, key("Gone", 0, u32::MAX, slot(0))),
        (freed, value),
    ] {
        let start = hbin.len();
        hbin.extend_from_slice(&size.to_le_bytes());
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

fn run_with(catalog: Catalog, input: &Path, out: &Path, parallel: bool) -> RunSummary {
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

fn manifest_of(out: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap()
}

fn evidence_folder(root: &Path) -> PathBuf {
    folder(root, &[(format!("{CONFIG}/SYSTEM"), hive_with_deleted())])
}

#[test]
fn deleted_keys_and_values_go_to_their_own_file_with_their_hive() {
    for parallel in [false, true] {
        let dir = TempDir::new(if parallel {
            "recover-par"
        } else {
            "recover-ser"
        });
        let c = evidence_folder(dir.path());
        let out = dir.path().join("out");
        let summary = run_with(
            Catalog::standard().with_deleted_recovery(),
            &c,
            &out,
            parallel,
        );
        assert_eq!(summary.sources[0].recovered, Some(2));
        let text =
            std::fs::read_to_string(out.join(&summary.sources[0].dir).join("recovered.jsonl"))
                .unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert_eq!(lines[0]["kind"], "key");
        assert_eq!(lines[0]["hive"], "SYSTEM");
        assert_eq!(lines[0]["name"], "Gone");
        assert_eq!(lines[0]["parent"], "ROOT");
        assert_eq!(lines[0]["recovery"], "deleted_metadata");
        assert!(lines[0]["cell"].as_u64().is_some());
        assert_eq!(lines[1]["kind"], "value");
        assert_eq!(lines[1]["hive"], "SYSTEM");
        assert_eq!(lines[1]["name"], "n");
        assert_eq!(lines[1]["data"], 7);
        assert_eq!(manifest_of(&out)["recover_deleted"], true);
        assert!(manifest_of(&out)["outputs"]
            .as_object()
            .unwrap()
            .keys()
            .any(|k| k.ends_with("recovered.jsonl")));
    }
}

#[test]
fn nothing_is_carved_unless_asked() {
    let dir = TempDir::new("recover-off");
    let c = evidence_folder(dir.path());
    let out = dir.path().join("out");
    let summary = run_with(Catalog::standard(), &c, &out, false);
    assert_eq!(summary.sources[0].recovered, None);
    assert!(!out
        .join(&summary.sources[0].dir)
        .join("recovered.jsonl")
        .exists());
    assert!(manifest_of(&out).get("recover_deleted").is_none());
    let timeline = |out: &Path| {
        std::fs::read(out.join(&summary.sources[0].dir).join("timeline.jsonl")).unwrap()
    };
    let with = dir.path().join("with");
    run_with(
        Catalog::standard().with_deleted_recovery(),
        &c,
        &with,
        false,
    );
    assert_eq!(
        timeline(&out),
        timeline(&with),
        "recovered items must not enter the timeline"
    );
}

#[test]
fn the_flag_reaches_the_run() {
    let dir = TempDir::new("recover-cli");
    let c = evidence_folder(dir.path());
    let out = dir.path().join("out");
    let done = Command::new(env!("CARGO_BIN_EXE_frnsc-pipeline"))
        .args(["run", "--host", "TEST-HOST", "--recover-deleted", "--input"])
        .arg(&c)
        .arg("--out")
        .arg(&out)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&done.stdout).into_owned();
    assert!(done.status.success(), "{text}");
    assert!(text.contains("2 deleted"), "{text}");
    assert_eq!(manifest_of(&out)["recover_deleted"], true);
}

/// A SRUM database with one more table, no parser's: a current row, a flagged version of it
/// that differs, and a flagged row of another id.
fn srum_with_remnants() -> Vec<u8> {
    use frnsc_esedb::fixtures::{Record, TableBuilder};
    use frnsc_esedb::ColumnType;
    let row = |id: i32, value: i32| Record::new().long(1, id).long(2, value);
    let table = TableBuilder::new(
        "{NEW-TABLE}",
        &[
            (1, ColumnType::Long, "AutoIncId"),
            (2, ColumnType::Long, "Value"),
        ],
    )
    .with_row(row(1, 10))
    .deleted_row(row(1, 99))
    .deleted_row(row(2, 20));
    frnsc_esedb::fixtures::srum::srum_builder()
        .with_table(table)
        .build()
        .unwrap()
}

fn srum_folder(root: &Path) -> PathBuf {
    folder(
        root,
        &[(
            "Windows/System32/sru/SRUDB.dat".to_string(),
            srum_with_remnants(),
        )],
    )
}

fn source_file(out: &Path, summary: &RunSummary, name: &str) -> String {
    std::fs::read_to_string(out.join(&summary.sources[0].dir).join(name)).unwrap()
}

#[test]
fn srum_remnants_go_to_their_own_file() {
    let dir = TempDir::new("remnants");
    let c = srum_folder(dir.path());
    let out = dir.path().join("out");
    let summary = run_with(Catalog::standard().with_deleted_recovery(), &c, &out, false);
    let text = source_file(&out, &summary, "recovered-records.jsonl");
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert_eq!(lines[0]["table"], "{NEW-TABLE}");
    assert_eq!(lines[0]["state"], "flagged_deleted");
    assert_eq!(lines[0]["relation"], "differs");
    assert_eq!(lines[1]["relation"], "none_current");
    assert!(!source_file(&out, &summary, "timeline.jsonl").contains("flagged_deleted"));

    let database = &summary.sources[0].databases[0];
    assert_eq!(database.parser, "windows.srum");
    assert_eq!(database.unparsed_tables, ["{NEW-TABLE}"]);
    let remnants = database.remnants.as_ref().unwrap();
    assert_eq!(remnants.flagged_deleted["differs"], 1);
    assert_eq!(remnants.flagged_deleted["none_current"], 1);
    assert_eq!(remnants.not_searched, "freed pages and secondary indexes");
    assert!(manifest_of(&out)["outputs"]
        .as_object()
        .unwrap()
        .keys()
        .any(|k| k.ends_with("recovered-records.jsonl")));
}

#[test]
fn without_the_flag_the_summary_says_not_looked_for() {
    let dir = TempDir::new("remnants-off");
    let c = srum_folder(dir.path());
    let out = dir.path().join("out");
    let summary = run_with(Catalog::standard(), &c, &out, false);
    let json = serde_json::to_value(&summary.sources[0]).unwrap();
    assert_eq!(json["databases"][0]["unparsed_tables"][0], "{NEW-TABLE}");
    assert!(json["databases"][0]["remnants"].is_null(), "{json}");
    assert!(json["databases"][0]
        .as_object()
        .unwrap()
        .contains_key("remnants"));
    assert!(!out
        .join(&summary.sources[0].dir)
        .join("recovered-records.jsonl")
        .exists());
}

#[test]
fn a_parallel_and_a_serial_run_write_the_same_remnants() {
    let dir = TempDir::new("remnants-par");
    let c = srum_folder(dir.path());
    let written: Vec<String> = [false, true]
        .into_iter()
        .map(|parallel| {
            let out = dir.path().join(format!("out-{parallel}"));
            let summary = run_with(
                Catalog::standard().with_deleted_recovery(),
                &c,
                &out,
                parallel,
            );
            source_file(&out, &summary, "recovered-records.jsonl")
        })
        .collect();
    assert_eq!(written[0], written[1]);
    assert!(!written[0].is_empty());
}

/// Runs over a folder holding `database` as `SRUDB.dat`, recovering.
fn recover_srum(name: &str, database: Vec<u8>) -> (TempDir, PathBuf, RunSummary) {
    let dir = TempDir::new(name);
    let c = folder(
        dir.path(),
        &[("Windows/System32/sru/SRUDB.dat".to_string(), database)],
    );
    let out = dir.path().join("out");
    let summary = run_with(Catalog::standard().with_deleted_recovery(), &c, &out, false);
    (dir, out, summary)
}

#[test]
fn a_database_without_its_id_map_lists_every_table() {
    use frnsc_esedb::fixtures::{EseDbBuilder, Record, TableBuilder};
    let table = TableBuilder::new("T", &[(1, frnsc_esedb::ColumnType::Long, "Id")])
        .with_row(Record::new().long(1, 1));
    let bytes = EseDbBuilder::new().with_table(table).build().unwrap();
    let (_dir, _out, summary) = recover_srum("remnants-nomap", bytes);
    assert_eq!(summary.sources[0].databases[0].unparsed_tables, ["T"]);
}

#[test]
fn a_database_not_searched_whole_is_its_own_loss() {
    use frnsc_esedb::fixtures::{Record, TableBuilder};
    let table = TableBuilder::new("{NEW-TABLE}", &[(1, frnsc_esedb::ColumnType::Long, "Id")])
        .with_row(Record::new().long(1, 1))
        .damaged_row();
    let bytes = frnsc_esedb::fixtures::srum::srum_builder()
        .with_table(table)
        .build()
        .unwrap();
    let (_dir, out, summary) = recover_srum("remnants-damaged", bytes);
    let source = &summary.sources[0];
    assert_eq!(source.losses.unsearched_databases, 1);
    assert_eq!(source.losses.registry_reads, 0);
    let remnants = source.databases[0].remnants.as_ref().unwrap();
    assert_eq!(remnants.incomplete_tables, ["{NEW-TABLE}"]);
    assert!(remnants.carved_note.contains("false match"));
    assert!(source_file(&out, &summary, "findings.jsonl").contains("recovering remnants"));
}

#[test]
fn webcache_search_and_bits_databases_are_parsed_and_described() {
    use frnsc_esedb::fixtures::{bits, search, webcache};
    let dir = TempDir::new("ese-more");
    let c = folder(
        dir.path(),
        &[
            (
                "Users/ana/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat".to_string(),
                webcache::database().unwrap(),
            ),
            (
                "ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb".to_string(),
                search::database().unwrap(),
            ),
            (
                "ProgramData/Microsoft/Network/Downloader/qmgr.db".to_string(),
                bits::sample().unwrap(),
            ),
        ],
    );
    let out = dir.path().join("out");
    let catalog = Catalog::standard()
        .with_deleted_recovery()
        .with_replay_budget(64);
    let summary = run_with(catalog, &c, &out, false);
    let timeline = source_file(&out, &summary, "timeline.jsonl");
    for field in ["webcache.url", "search.record", "bits.record"] {
        assert!(timeline.contains(field), "{field}");
    }
    // WebCache is left out of the recovery pass: its raw rows carry cookie values.
    let described: Vec<&str> = summary.sources[0]
        .databases
        .iter()
        .map(|d| d.parser)
        .collect();
    assert_eq!(described, ["windows.search", "windows.bits"]);
    assert!(summary.sources[0]
        .databases
        .iter()
        .all(|d| d.error.is_none() && d.remnants.is_some()));
}

#[test]
fn directory_and_update_databases_are_parsed_and_the_directory_stays_out_of_the_raw_files() {
    use frnsc_esedb::fixtures::{ntds, update_history};
    let dir = TempDir::new("ese-ntds");
    let c = folder(
        dir.path(),
        &[
            ("Windows/NTDS/ntds.dit".to_string(), ntds::sample().unwrap()),
            (
                "Windows/SoftwareDistribution/DataStore/DataStore.edb".to_string(),
                update_history::sample().unwrap(),
            ),
        ],
    );
    let out = dir.path().join("out");
    let catalog = Catalog::standard()
        .with_deleted_recovery()
        .with_replay_budget(64);
    let summary = run_with(catalog, &c, &out, false);
    let timeline = source_file(&out, &summary, "timeline.jsonl");
    for field in ["ntds.record", "update_history.title"] {
        assert!(timeline.contains(field), "{field}");
    }
    // The directory's raw rows carry password hashes.
    let described: Vec<&str> = summary.sources[0]
        .databases
        .iter()
        .map(|d| d.parser)
        .collect();
    assert_eq!(described, ["windows.update_history"]);
}
