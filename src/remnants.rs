//! The SRUM and UAL databases of a source: what of each no parser reads, and, when the run asks
//! for them, the rows their pages still hold and their tables no longer offer, in
//! `recovered-records.jsonl`, apart from the timeline.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::ops::ControlFlow;
use std::path::Path;

use forensic_rs::prelude::*;
use frnsc_esedb::ese::coverage::{coverage, default_key};
use frnsc_esedb::ese::remnants::{
    json, scan_table, Labelled, Options, Relation, State, CARVED_CAVEAT, NOT_SEARCHED,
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
    /// It needs its transaction logs, which are not replayed.
    pub dirty: bool,
    /// Tables no parser reads.
    pub unparsed_tables: Vec<String>,
    pub catalog_incomplete: bool,
    /// Why it could not be opened.
    pub error: Option<String>,
    /// `null` when remnants were not looked for.
    pub remnants: Option<RemnantCounts>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemnantCounts {
    /// Flagged entries, by relation to the current row of their id.
    pub flagged_deleted: BTreeMap<&'static str, u64>,
    /// Records carved from free space, by the same relations.
    pub carved: BTreeMap<&'static str, u64>,
    /// Candidates the admission checks dropped.
    pub rejected: u64,
    /// Tables that could not be read whole.
    pub incomplete_tables: Vec<String>,
    pub not_searched: &'static str,
    pub carved_note: &'static str,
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
            said.push("not cleanly shut down, logs not replayed".to_string());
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

/// Describes every SRUM and UAL database of `sources`; with `recover`, also writes their remnants
/// into `<dir>/recovered-records.jsonl`.
pub fn pass(
    sources: &TriageSources,
    triage: &TriageContext,
    dir: &Path,
    recover: bool,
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
    let kinds: [(&'static str, Locate); 2] = [
        (
            frnsc_esedb::srum::parser::PARSER_ID,
            frnsc_esedb::srum::locate_databases,
        ),
        (
            frnsc_esedb::ual::PARSER_ID,
            frnsc_esedb::ual::locate_databases,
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
            let summary = match db {
                Ok(db) => {
                    let found = coverage(&db);
                    let remnants = match out.as_mut() {
                        Some(out) => Some(recover_database(&db, &name, out)?),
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
                        unparsed_tables: match found {
                            Some(found) => found.unparsed_tables,
                            // Not recognized: no parser reads any of it.
                            None => db
                                .table_names()
                                .into_iter()
                                .filter(|t| !t.starts_with("MSys"))
                                .map(str::to_string)
                                .collect(),
                        },
                        catalog_incomplete: db.catalog_incomplete().is_some(),
                        error: None,
                        remnants,
                    }
                }
                // The parser reports the same failure: it is listed here, not counted twice.
                Err(e) => DatabaseSummary {
                    path: name,
                    parser,
                    dirty: false,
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
    Ok(pass)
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

fn recover_database(db: &EseDb, path: &str, out: &mut impl Write) -> ForensicResult<RemnantCounts> {
    let ids = db
        .table("SruDbIdMapTable")
        .ok()
        .map(|t| SrumIdIndex::load(t.iter_rows()));
    let mut counts = RemnantCounts {
        flagged_deleted: BTreeMap::new(),
        carved: BTreeMap::new(),
        rejected: 0,
        incomplete_tables: Vec::new(),
        not_searched: NOT_SEARCHED,
        carved_note: CARVED_CAVEAT,
    };
    let mut written: ForensicResult<()> = Ok(());
    for table in db.table_names() {
        let options = Options {
            current: false,
            key: default_key(db, table),
            ..Options::default()
        };
        let scan = scan_table(db, table, &options, &mut |record| {
            let by_relation = match record.state {
                State::Carved => &mut counts.carved,
                _ => &mut counts.flagged_deleted,
            };
            let relation = record.relation.unwrap_or(Relation::NotCompared);
            *by_relation
                .entry(json::relation_name(relation))
                .or_default() += 1;
            let mut line = json::line(path, &record);
            if let Some(ids) = &ids {
                line["current_id_map"] = names(ids, &record);
            }
            written = serde_json::to_writer(&mut *out, &line)
                .map_err(|e| ForensicError::other("recovery", e.to_string()))
                .and_then(|()| Ok(out.write_all(b"\n")?));
            match written {
                Ok(()) => ControlFlow::Continue(()),
                Err(_) => ControlFlow::Break(()),
            }
        })?;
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
