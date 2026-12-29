//! The SRUM and UAL databases of a source: what of each no parser reads; every change the
//! transaction logs beside it hold, in `log-history.jsonl`; and, when the run asks for them, the
//! rows their pages still hold and their tables no longer offer, in `recovered-records.jsonl`,
//! apart from the timeline.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;

use forensic_rs::prelude::*;
use frnsc_esedb::ese::coverage::{coverage, default_key};
use frnsc_esedb::ese::log::replay::history::{read_logs, Replayed};
use frnsc_esedb::ese::log::replay::{logs_beside, Options as Replaying, ReplayError};
use frnsc_esedb::ese::remnants::{
    json, scan_replayed, scan_table, Labelled, Options, Relation, State, CARVED_CAVEAT,
    NOT_SEARCHED,
};
use frnsc_esedb::srum::{AppEntry, SrumIdIndex};
use frnsc_esedb::EseDb;
use serde::Serialize;

/// One database in a source's summary.
#[derive(Debug, Clone, Serialize)]
pub struct DatabaseSummary {
    pub path: String,
    /// The parser that looks for this database.
    pub parser: &'static str,
    /// It was not shut down cleanly, so it needs its transaction logs.
    pub dirty: bool,
    /// What reading its logs gave. Absent when no log set of this database is beside it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replay: Option<LogSummary>,
    /// Tables no parser reads.
    pub unparsed_tables: Vec<String>,
    pub catalog_incomplete: bool,
    /// Why it could not be opened.
    pub error: Option<String>,
    /// `null` when remnants were not looked for.
    pub remnants: Option<RemnantCounts>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct LogSummary {
    /// Changes the logs hold, each a line of `log-history.jsonl`.
    pub changes: u64,
    /// Row records applied to pages. None for a database shut down cleanly.
    pub applied: u64,
    /// Why the logs could not be replayed: the records and remnants are then the file's.
    pub refused: Option<String>,
    /// Where reading stopped short of the end of the logs.
    pub stopped_at: Vec<String>,
    /// Not every insert that never committed could be followed.
    pub uncommitted_partial: bool,
    /// Log files of the set that did not open or parse: what they hold is missing.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unread_logs: Vec<String>,
    /// Of the changes, those only recycled log segments hold: history, never records.
    #[serde(skip_serializing_if = "is_zero")]
    pub carved: u64,
    /// Records left out of the carving because part of them is gone.
    #[serde(skip_serializing_if = "is_zero")]
    pub carved_split_records: u64,
    /// Recycled segments not read to their end.
    #[serde(skip_serializing_if = "is_zero")]
    pub carved_unreadable_segments: u64,
    /// Files not carved because their header names another log set, or could be of one.
    #[serde(skip_serializing_if = "is_zero")]
    pub carved_other_set_files: u64,
    /// The recycled segments were not all carved.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub carved_partial: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemnantCounts {
    /// Flagged entries, by relation to the current row of their id.
    pub flagged_deleted: BTreeMap<&'static str, u64>,
    /// Records carved from free space, by the same relations.
    pub carved: BTreeMap<&'static str, u64>,
    /// Flagged entries only an insert that never committed left: no row was deleted there.
    #[serde(skip_serializing_if = "is_zero")]
    pub never_committed: u64,
    /// Candidates the admission checks dropped.
    pub rejected: u64,
    /// Tables that could not be read whole.
    pub incomplete_tables: Vec<String>,
    pub not_searched: &'static str,
    pub carved_note: &'static str,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl RemnantCounts {
    pub fn total(&self) -> u64 {
        self.flagged_deleted
            .values()
            .chain(self.carved.values())
            .sum()
    }
}

impl DatabaseSummary {
    /// What a run prints about this database.
    pub fn console_line(&self) -> String {
        let mut said = vec![match (&self.error, &self.remnants) {
            (Some(_), _) => "could not be opened".to_string(),
            (None, Some(r)) => format!(
                "{} ESE remnant(s) in recovered-records.jsonl ({NOT_SEARCHED} not searched)",
                r.total()
            ),
            (None, None) => "remnants were not looked for".to_string(),
        }];
        if !self.unparsed_tables.is_empty() {
            said.push(format!(
                "{} table(s) no parser reads",
                self.unparsed_tables.len()
            ));
        }
        if self.dirty {
            said.push(
                match &self.replay {
                    Some(LogSummary { refused: None, .. }) => {
                        "not cleanly shut down, logs replayed"
                    }
                    Some(_) => "not cleanly shut down, logs could not be replayed",
                    None => "not cleanly shut down, logs not replayed",
                }
                .to_string(),
            );
        }
        let unread = self.replay.as_ref().map_or(0, |l| l.unread_logs.len());
        if unread > 0 {
            said.push(format!("{unread} log file(s) could not be read"));
        }
        if let Some(logs) = self.replay.as_ref().filter(|l| l.changes > 0) {
            said.push(format!(
                "{} logged change(s) in log-history.jsonl",
                logs.changes
            ));
        }
        format!("{}: {}", self.path, said.join("; "))
    }
}

/// What the pass over a source's databases gave.
#[derive(Debug, Default)]
pub struct Pass {
    pub databases: Vec<DatabaseSummary>,
    /// Databases that could not be searched whole.
    pub findings: Vec<Finding>,
}

type Locate = fn(&ParseContext<'_>) -> ForensicResult<(Vec<FPathBuf>, Vec<ForensicError>)>;

/// Describes every SRUM, UAL, Windows Search and BITS database of `sources`; with `recover`, also writes their remnants
/// into `<dir>/recovered-records.jsonl`.
pub fn pass(
    sources: &TriageSources,
    triage: &TriageContext,
    dir: &Path,
    recover: bool,
    replaying: Replaying,
) -> ForensicResult<Pass> {
    let mut out = match recover {
        true => Some(BufWriter::new(File::create(
            dir.join("recovered-records.jsonl"),
        )?)),
        false => None,
    };
    let cancellation = CancellationToken::new();
    let context = ParseContext::new(sources, triage, &cancellation);
    let mut pass = Pass::default();
    let Some(fs) = context.vfs() else {
        return Ok(pass);
    };
    // Created with the first database that has logs beside it.
    let mut history = None;
    // WebCache and ntds.dit are not here: these files hold raw rows, and theirs hold cookie
    // values and password hashes.
    let kinds: [(&'static str, Locate); 5] = [
        (
            frnsc_esedb::srum::parser::PARSER_ID,
            frnsc_esedb::srum::locate_databases,
        ),
        (
            frnsc_esedb::ual::PARSER_ID,
            frnsc_esedb::ual::locate_databases,
        ),
        (
            frnsc_esedb::search::PARSER_ID,
            frnsc_esedb::search::locate_databases,
        ),
        (
            frnsc_esedb::bits::PARSER_ID,
            frnsc_esedb::bits::locate_databases,
        ),
        (
            frnsc_esedb::update_history::PARSER_ID,
            frnsc_esedb::update_history::locate_databases,
        ),
    ];
    for (parser, locate) in kinds {
        // What kept the search from being whole is the parser's to report, and so is a source
        // it cannot search at all.
        let Ok((paths, _)) = locate(&context) else {
            continue;
        };
        for path in paths {
            let name = path.to_string();
            let db = fs.open(path.as_path()).and_then(EseDb::from_virtual_file);
            // Log replay asks the logs for the name: copies of a database keep its signature.
            let db = db.map(|db| match path.file_name() {
                Some(file) => db.with_file_name(file),
                None => db,
            });
            let summary = match db {
                Ok(db) => {
                    let (replayed, replay) =
                        through_logs(&db, fs, path.as_path(), &name, dir, &mut history, replaying)?;
                    // What recovery would leave is what is described.
                    let rows = replayed.as_ref().map_or(&db, |r| &r.db);
                    let found = coverage(rows);
                    let remnants = match out.as_mut() {
                        Some(out) => Some(recover_database(&db, replayed.as_ref(), &name, out)?),
                        None => None,
                    };
                    if let Some(tables) = remnants
                        .as_ref()
                        .map(|r| &r.incomplete_tables)
                        .filter(|t| !t.is_empty())
                    {
                        pass.findings.push(Finding::from_error(
                            format!("recovering remnants of {name}"),
                            &ForensicError::invalid_format(
                                "ESE",
                                format!("not read whole: {}", tables.join(", ")),
                            ),
                        ));
                    }
                    DatabaseSummary {
                        path: name,
                        parser,
                        dirty: db.header().requires_log_replay(),
                        replay,
                        unparsed_tables: match found {
                            Some(found) => found.unparsed_tables,
                            // Not recognized: no parser reads any of it.
                            None => rows
                                .table_names()
                                .into_iter()
                                .filter(|t| !t.starts_with("MSys"))
                                .map(str::to_string)
                                .collect(),
                        },
                        catalog_incomplete: rows.catalog_incomplete().is_some(),
                        error: None,
                        remnants,
                    }
                }
                // The parser reports the same failure: it is listed here, not counted twice.
                Err(e) => DatabaseSummary {
                    path: name,
                    parser,
                    dirty: false,
                    replay: None,
                    unparsed_tables: Vec::new(),
                    catalog_incomplete: false,
                    error: Some(e.to_string()),
                    remnants: None,
                },
            };
            pass.databases.push(summary);
        }
    }
    if let Some(mut out) = out {
        out.flush()?;
    }
    if let Some(mut history) = history {
        history.flush()?;
    }
    Ok(pass)
}

/// Writes every change the logs beside `db` hold into `log-history.jsonl`. Gives the recovered
/// database too, when `db` needed its logs and they could be replayed.
fn through_logs(
    db: &EseDb,
    fs: &Arc<dyn FileSystem>,
    path: &FPath,
    name: &str,
    dir: &Path,
    history: &mut Option<BufWriter<File>>,
    replaying: Replaying,
) -> ForensicResult<(Option<Replayed>, Option<LogSummary>)> {
    let set = match logs_beside(db, fs, path) {
        Ok(Some(set)) => set,
        Ok(None) => return Ok((None, None)),
        Err(e) => {
            let summary = LogSummary {
                refused: Some(format!("looking for the logs: {e}")),
                ..LogSummary::default()
            };
            return Ok((None, Some(summary)));
        }
    };
    let out = match history {
        Some(out) => out,
        None => history.insert(BufWriter::new(File::create(dir.join("log-history.jsonl"))?)),
    };
    let logs = read_logs(db, &set, replaying);
    let mut summary = LogSummary {
        stopped_at: logs.stopped_at.iter().map(|at| format!("{at:?}")).collect(),
        unread_logs: set.unread.clone(),
        ..LogSummary::default()
    };
    let mut written: ForensicResult<()> = Ok(());
    let uncommitted = logs.changes(db, &set, &mut |entry| {
        if written.is_ok() {
            summary.changes += 1;
            written = write_line(out, &json::history_line(name, &entry));
        }
    });
    // What only recycled segments hold comes after, each line labelled.
    let carved = logs.carved(db, &set, &mut |entry| {
        if written.is_ok() {
            summary.changes += 1;
            written = write_line(out, &json::history_line(name, &entry));
        }
    });
    written?;
    summary.carved = carved.listed;
    summary.carved_split_records = carved.split;
    summary.carved_unreadable_segments = carved.unreadable_segments;
    summary.carved_other_set_files = carved.other_set_files;
    summary.carved_partial = carved.partial;
    summary.uncommitted_partial = uncommitted.partial;
    let replayed = match logs.replayed {
        Ok((recovered, report)) => {
            summary.applied = report.applied;
            summary
                .stopped_at
                .extend(report.cut_off.map(|at| format!("{at:?}")));
            // A database shut down cleanly is the file, so its remnants are told as ever.
            db.header().requires_log_replay().then_some(Replayed {
                db: recovered,
                report,
                uncommitted,
            })
        }
        Err(e) => {
            summary.refused = Some(match e {
                ReplayError::Budget => format!("{e}; raise it with --replay-budget"),
                _ => e.to_string(),
            });
            None
        }
    };
    Ok((replayed, Some(summary)))
}

fn write_line(out: &mut impl Write, line: &serde_json::Value) -> ForensicResult<()> {
    serde_json::to_writer(&mut *out, line)
        .map_err(|e| ForensicError::other("recovery", e.to_string()))?;
    Ok(out.write_all(b"\n")?)
}

/// The names `SruDbIdMapTable` gives today to the ids a remnant holds. An id may have named
/// something else when the remnant was written.
fn names(ids: &SrumIdIndex, record: &Labelled<'_>) -> serde_json::Value {
    let app = record
        .row
        .get_i64("AppId")
        .and_then(|id| ids.resolve_app(id))
        .map(|app| match app {
            AppEntry::Path(s) | AppEntry::StoreApp(s) => s.as_str(),
            AppEntry::Temporal { name, .. } => name.as_str(),
        });
    let user = record
        .row
        .get_i64("UserId")
        .and_then(|id| ids.resolve_user(id));
    serde_json::json!({ "app_name": app, "user_name": user })
}

fn recover_database(
    db: &EseDb,
    replayed: Option<&Replayed>,
    path: &str,
    out: &mut impl Write,
) -> ForensicResult<RemnantCounts> {
    let rows = replayed.map_or(db, |r| &r.db);
    let ids = rows
        .table("SruDbIdMapTable")
        .ok()
        .map(|t| SrumIdIndex::load(t.iter_rows()));
    let mut counts = RemnantCounts {
        flagged_deleted: BTreeMap::new(),
        carved: BTreeMap::new(),
        never_committed: 0,
        rejected: 0,
        incomplete_tables: Vec::new(),
        not_searched: NOT_SEARCHED,
        carved_note: CARVED_CAVEAT,
    };
    let mut written: ForensicResult<()> = Ok(());
    // A table the logs drop still holds its remnants in the file.
    let mut tables = rows.table_names();
    for table in db.table_names() {
        if !tables.contains(&table) {
            tables.push(table);
        }
    }
    for table in tables {
        let options = Options {
            current: false,
            key: default_key(rows, table),
            ..Options::default()
        };
        let mut visit = |record: Labelled<'_>| {
            if record.state == State::NeverCommitted {
                counts.never_committed += 1;
            } else {
                let by_relation = match record.state {
                    State::Carved => &mut counts.carved,
                    _ => &mut counts.flagged_deleted,
                };
                let relation = record.relation.unwrap_or(Relation::NotCompared);
                *by_relation
                    .entry(json::relation_name(relation))
                    .or_default() += 1;
            }
            let mut line = json::line(path, &record);
            if let Some(ids) = &ids {
                line["current_id_map"] = names(ids, &record);
            }
            written = write_line(out, &line);
            match written {
                Ok(()) => ControlFlow::Continue(()),
                Err(_) => ControlFlow::Break(()),
            }
        };
        let scan = match replayed {
            Some(replayed) => scan_replayed(db, replayed, table, &options, &mut visit),
            None => scan_table(db, table, &options, &mut visit),
        }?;
        std::mem::replace(&mut written, Ok(()))?;
        counts.rejected += scan.rejected;
        if scan.incomplete.is_some() {
            counts.incomplete_tables.push(table.to_string());
        }
    }
    Ok(counts)
}

#[cfg(test)]
mod tst {
    use super::*;

    #[test]
    fn the_console_says_when_remnants_were_not_looked_for() {
        let summary = DatabaseSummary {
            path: "SRUDB.dat".into(),
            parser: "windows.srum",
            dirty: true,
            replay: None,
            unparsed_tables: vec!["x".into()],
            catalog_incomplete: false,
            error: None,
            remnants: None,
        };
        assert_eq!(
            summary.console_line(),
            "SRUDB.dat: remnants were not looked for; 1 table(s) no parser reads; \
             not cleanly shut down, logs not replayed"
        );
    }
}
