//! A dirty SRUM database and its transaction logs: what a run makes of them.

mod common;

use std::path::{Path, PathBuf};

use common::TempDir;
use frnsc_esedb::ese::column::ColumnType;
use frnsc_esedb::fixtures::logs::LogBuilder;
use frnsc_esedb::fixtures::{
    EseDbBuilder, Record, TableBuilder, FIRST_TABLE_ID, FIRST_TABLE_PAGE, PAGE_SIZE,
};
use frnsc_esedb::EseLogSet;
use frnsc_pipeline::catalog::Catalog;
use frnsc_pipeline::evidence;
use frnsc_pipeline::run::{run, RunOptions, RunSummary};
use serde_json::Value;

const SRU: &str = "Windows/System32/sru";
const NETWORK: &str = "{973F5D5C-1D90-4944-BE8E-24B94231A174}";
const SIGNATURE: [u8; 28] = [7; 28];
const SESSION: u16 = 9;

fn row_of(id: i32) -> Record {
    Record::new()
        .long(1, id)
        .datetime(2, 45_000.0 + f64::from(id))
        .long(3, 2)
        .long(4, 10)
}

/// A flag delete of line `line` of the network table, whose page is at dbtime 5.
fn delete(line: u16, version: u32) -> Vec<u8> {
    let mut out = vec![0u8; 44];
    out[0] = 32;
    out[1..3].copy_from_slice(&SESSION.to_le_bytes());
    out[3] = 1;
    out[4..8].copy_from_slice(&FIRST_TABLE_PAGE.to_le_bytes());
    let before = 4 + u64::from(version);
    out[8..16].copy_from_slice(&(before + 1).to_le_bytes());
    out[16..24].copy_from_slice(&before.to_le_bytes());
    out[28] = 1;
    out[29..31].copy_from_slice(&line.to_le_bytes());
    out[31] = 1;
    out[32..36].copy_from_slice(&version.to_le_bytes());
    out[36..40].copy_from_slice(&FIRST_TABLE_PAGE.to_le_bytes());
    out[40..44].copy_from_slice(&FIRST_TABLE_ID.to_le_bytes());
    out
}

fn transaction(records: &[Vec<u8>], commit: bool) -> Vec<Vec<u8>> {
    let mut out = vec![[&[5u8][..], &SESSION.to_le_bytes(), &[0x10]].concat()];
    out.extend_from_slice(records);
    if commit {
        out.push([&[6u8][..], &SESSION.to_le_bytes(), &[0]].concat());
    }
    out
}

/// Row 1 deleted and committed, row 2's delete left open.
fn log() -> Vec<u8> {
    let mut log = LogBuilder::new(1, 8);
    log.attach(1, SIGNATURE)
        .attached_from("C:\\Windows\\System32\\sru\\SRUDB.dat");
    let mut records = transaction(&[delete(0, 1)], true);
    records.extend(transaction(&[delete(1, 2)], false));
    for record in &records {
        log.record(record);
    }
    log.build().remove(0)
}

fn database(log_signature: [u8; 28]) -> Vec<u8> {
    let columns = [
        (1, ColumnType::Long, "AutoIncId"),
        (2, ColumnType::DateTime, "TimeStamp"),
        (3, ColumnType::Long, "AppId"),
        (4, ColumnType::Long, "UserId"),
    ];
    let ids = [
        (1, ColumnType::Long, "IdType"),
        (2, ColumnType::Long, "IdIndex"),
    ];
    let mut bytes = EseDbBuilder::new()
        .with_table(TableBuilder::new(NETWORK, &columns).with_rows([row_of(1), row_of(2)]))
        .with_table(
            TableBuilder::new("SruDbIdMapTable", &ids)
                .with_rows([Record::new().long(1, 0).long(2, 2)]),
        )
        .build()
        .unwrap();
    bytes[24..52].copy_from_slice(&SIGNATURE);
    bytes[108..136].copy_from_slice(&log_signature);
    bytes[296..300].copy_from_slice(&1u32.to_le_bytes());
    bytes[300..304].copy_from_slice(&1u32.to_le_bytes());
    let at = (FIRST_TABLE_PAGE as usize + 1) * PAGE_SIZE + 8;
    bytes[at..at + 8].copy_from_slice(&5u64.to_le_bytes());
    bytes
}

/// An evidence folder holding the database, with its logs when `with_logs`.
fn folder(root: &Path, with_logs: bool) -> PathBuf {
    let c = root.join("C");
    let sru = c.join(SRU);
    std::fs::create_dir_all(&sru).unwrap();
    let log = log();
    let probe = root.join("probe");
    std::fs::create_dir_all(&probe).unwrap();
    std::fs::write(probe.join("SRU00001.log"), &log).unwrap();
    let signature = EseLogSet::discover(&probe).unwrap()[0].log_signature;
    std::fs::write(sru.join("SRUDB.dat"), database(signature)).unwrap();
    if with_logs {
        std::fs::write(sru.join("SRU00001.log"), log).unwrap();
    }
    c
}

fn run_over(input: &Path, out: &Path, parallel: bool) -> RunSummary {
    let catalog = Catalog::standard().with_deleted_recovery();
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

fn lines(out: &Path, summary: &RunSummary, name: &str) -> Vec<Value> {
    std::fs::read_to_string(out.join(&summary.sources[0].dir).join(name))
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn the_timeline_is_the_recovered_one_and_every_change_is_listed() {
    for parallel in [false, true] {
        let dir = TempDir::new(if parallel { "logs-par" } else { "logs-ser" });
        let c = folder(dir.path(), true);
        let out = dir.path().join("out");
        let summary = run_over(&c, &out, parallel);
        let timeline =
            std::fs::read_to_string(out.join(&summary.sources[0].dir).join("timeline.jsonl"))
                .unwrap();
        assert_eq!(timeline.lines().count(), 2, "{timeline}");
        assert_eq!(
            timeline
                .lines()
                .filter(|l| l.contains("ese.log.deleted"))
                .count(),
            1,
            "{timeline}"
        );

        let history = lines(&out, &summary, "log-history.jsonl");
        let fates: Vec<&str> = history.iter().filter_map(|l| l["fate"].as_str()).collect();
        assert_eq!(fates, ["committed", "unfinished"]);
        // The delete nothing committed is no remnant of a deleted row.
        assert!(lines(&out, &summary, "recovered-records.jsonl")
            .iter()
            .all(|l| l["state"] != "current"));

        let database = serde_json::to_value(&summary.sources[0].databases[0]).unwrap();
        assert_eq!(database["replay"]["changes"], 2, "{database}");
        assert_eq!(database["replay"]["refused"], Value::Null);
        assert!(summary.sources[0].databases[0]
            .console_line()
            .contains("logs replayed"));
    }
}

/// What a reused `tmp` log still holds of generation 5 is history, and never a record.
#[test]
fn a_recycled_segment_is_listed_and_changes_no_timeline() {
    let dir = TempDir::new("logs-carved");
    let c = folder(dir.path(), true);
    let mut old = LogBuilder::new(5, 8);
    old.attach(1, SIGNATURE);
    // The last piece of a record whose beginning is gone.
    old.record(&[77, 4, 0, 1, 2, 3, 4]);
    for record in &transaction(&[delete(1, 2)], true) {
        old.record(record);
    }
    let mut old = old.build().remove(0);
    old[..4096].fill(0);
    std::fs::write(c.join(SRU).join("SRUtmp.log"), old).unwrap();
    let out = dir.path().join("out");
    let summary = run_over(&c, &out, false);

    let history = lines(&out, &summary, "log-history.jsonl");
    let carved: Vec<&Value> = history.iter().filter(|l| l["carved"] == true).collect();
    assert_eq!(carved.len(), 1, "{history:?}");
    assert_eq!(carved[0]["database_match"], "unverified");
    let timeline =
        std::fs::read_to_string(out.join(&summary.sources[0].dir).join("timeline.jsonl")).unwrap();
    assert_eq!(timeline.matches("ese.log.deleted").count(), 1, "{timeline}");
    let database = serde_json::to_value(&summary.sources[0].databases[0]).unwrap();
    assert_eq!(database["replay"]["changes"], 3, "{database}");
    assert_eq!(database["replay"]["carved"], 1, "{database}");
    assert_eq!(database["replay"]["carved_split_records"], 1, "{database}");
}

/// The parsers and the history both take the budget: neither replays past it.
#[test]
fn a_replay_budget_the_logs_exceed_leaves_the_files_rows_and_says_so() {
    let dir = TempDir::new("logs-budget");
    let c = folder(dir.path(), true);
    let out = dir.path().join("out");
    let done = std::process::Command::new(env!("CARGO_BIN_EXE_frnsc-pipeline"))
        .args([
            "run",
            "--host",
            "TEST-HOST",
            "--replay-budget",
            "0",
            "--input",
        ])
        .arg(&c)
        .arg("--out")
        .arg(&out)
        .output()
        .unwrap();
    assert!(done.status.success(), "{done:?}");
    let read = |name: &str| -> Value {
        serde_json::from_slice(&std::fs::read(out.join(name)).unwrap()).unwrap()
    };
    assert_eq!(read("manifest.json")["replay_budget_mib"], 0);
    let summary = read("summary.json");
    let source = &summary["sources"][0];
    let refused = source["databases"][0]["replay"]["refused"]
        .as_str()
        .unwrap_or_default();
    assert!(refused.contains("--replay-budget"), "{summary}");
    let at = out.join(source["dir"].as_str().unwrap());
    let timeline = std::fs::read_to_string(at.join("timeline.jsonl")).unwrap();
    assert_eq!(timeline.lines().count(), 2, "{timeline}");
    assert!(!timeline.contains("ese.log.deleted"), "{timeline}");
    let findings = std::fs::read_to_string(at.join("findings.jsonl")).unwrap();
    assert!(findings.contains("replay budget"), "{findings}");
}

/// A run that did not set it does not name it.
#[test]
fn the_default_replay_budget_is_not_in_the_manifest() {
    let dir = TempDir::new("logs-budget-default");
    let c = folder(dir.path(), true);
    let out = dir.path().join("out");
    run_over(&c, &out, false);
    let manifest = std::fs::read_to_string(out.join("manifest.json")).unwrap_or_default();
    assert!(!manifest.contains("replay_budget"), "{manifest}");
}

#[test]
fn without_logs_nothing_about_them_is_written() {
    let dir = TempDir::new("logs-none");
    let c = folder(dir.path(), false);
    let out = dir.path().join("out");
    let summary = run_over(&c, &out, false);
    assert!(!out
        .join(&summary.sources[0].dir)
        .join("log-history.jsonl")
        .exists());
    let database = serde_json::to_value(&summary.sources[0].databases[0]).unwrap();
    assert!(database.get("replay").is_none(), "{database}");
}

#[test]
fn a_log_that_cannot_be_read_is_named() {
    let dir = TempDir::new("logs-unread");
    let c = folder(dir.path(), true);
    std::fs::write(c.join(SRU).join("SRU00002.log"), [1; 10]).unwrap();
    let out = dir.path().join("out");
    let summary = run_over(&c, &out, false);
    let database = &summary.sources[0].databases[0];
    let said = serde_json::to_value(database).unwrap();
    assert_eq!(said["replay"]["unread_logs"][0], "SRU00002.log", "{said}");
    assert!(database
        .console_line()
        .contains("1 log file(s) could not be read"));
}
