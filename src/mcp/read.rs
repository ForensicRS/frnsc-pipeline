//! Reading a run's outputs back, bounded (forensic-rs ADR-0008): every read streams the run's
//! files line by line with a capped line length, pages by a cursor, and caps the size of one
//! answer. Evidence-derived text is wrapped as untrusted; counts, ids and severities stay plain.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use forensic_rs::capabilities::{CapabilityError, CapabilityErrorKind, CapabilityResult};
use frnsc_mcp::envelope::untrusted;
use serde_json::{json, Value as Json};

use super::case::invalid;

/// Items per answer, at most.
pub(crate) const MAX_LIMIT: u64 = 200;
/// An answer stops adding items once it is this large (it always holds at least one).
pub(crate) const MAX_ANSWER_BYTES: usize = 256 * 1024;
/// A string inside a returned record or finding is cut to this many characters.
const MAX_STRING_CHARS: usize = 2048;
/// A line longer than this is skipped and counted, never parsed.
const MAX_LINE_BYTES: usize = 4 << 20;
/// `summary.json` larger than this is refused.
const MAX_SUMMARY_BYTES: u64 = 16 << 20;

fn unavailable(message: impl Into<String>) -> CapabilityError {
    CapabilityError::new(CapabilityErrorKind::Unavailable, message)
}

/// The run's `summary.json`.
fn summary_of(run_dir: &Path) -> CapabilityResult<Json> {
    let path = run_dir.join("summary.json");
    let meta = std::fs::metadata(&path).map_err(|_| unavailable("the run has no summary.json"))?;
    if meta.len() > MAX_SUMMARY_BYTES {
        return Err(unavailable("the run's summary.json is too large"));
    }
    let bytes = std::fs::read(&path).map_err(|_| unavailable("summary.json is unreadable"))?;
    serde_json::from_slice(&bytes).map_err(|_| unavailable("summary.json is not JSON"))
}

/// The run's source directories, in evidence order. A directory name that is not one plain
/// path component is refused.
fn source_dirs(run_dir: &Path) -> CapabilityResult<Vec<PathBuf>> {
    let summary = summary_of(run_dir)?;
    let mut dirs = Vec::new();
    for s in summary["sources"].as_array().into_iter().flatten() {
        let name = s["dir"].as_str().unwrap_or("");
        let plain = !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\']);
        if !plain {
            return Err(unavailable(
                "summary.json names an unexpected source directory",
            ));
        }
        dirs.push(run_dir.join(name));
    }
    Ok(dirs)
}

/// The manifest's sha256 and whether it says the run is reproducible.
pub(crate) fn manifest_of(run_dir: &Path) -> CapabilityResult<(String, bool)> {
    let path = run_dir.join("manifest.json");
    let digest = frnsc_plan::digest::sha256_file(&path)
        .map_err(|_| unavailable("the run has no manifest.json"))?;
    let reproducible = File::open(&path)
        .ok()
        .and_then(|f| serde_json::from_reader::<_, Json>(BufReader::new(f)).ok())
        .and_then(|m| m["reproducible"].as_bool())
        .unwrap_or(false);
    Ok((digest, reproducible))
}

/// `run_summary`: per source, the counts plain and the evidence-derived text wrapped.
pub(crate) fn run_summary(run_dir: &Path) -> CapabilityResult<Json> {
    let summary = summary_of(run_dir)?;
    let (manifest, reproducible) = manifest_of(run_dir)?;
    let sources: Vec<Json> = summary["sources"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .map(|(index, s)| {
            let skipped: Vec<Json> = s["parsers_skipped"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|p| json!({"parser": p["parser"], "reason": p["reason"], "detail": untrusted(p["detail"].clone())}))
                .collect();
            json!({
                "source": index,
                "label": untrusted(s["label"].clone()),
                "records": s["records"],
                "findings": s["findings"],
                "errors_total": s["errors_total"],
                "losses": s["losses"],
                "parsers_failed": s["parsers_failed"],
                "errors_by_kind": s["errors_by_kind"],
                "errors": untrusted(s["errors"].clone()),
                "parsers_run": s["parsers_run"],
                "parsers_skipped": skipped,
                "inventory": s["inventory"],
                "refused_opens": s["lock"]["denied_total"],
                "not_offered": s["lock"]["not_offered"],
            })
        })
        .collect();
    Ok(json!({
        "manifest": manifest,
        "reproducible": reproducible,
        "mode": summary["mode"],
        "losses": summary["losses"],
        "sources": sources,
        "unmounted": untrusted(summary["unmounted"].clone()),
    }))
}

/// Reads one line into `buf` (without the newline), at most [`MAX_LINE_BYTES`]. `None` at the
/// end; `Some(false)` when the line was longer and was skipped.
fn read_line(reader: &mut impl BufRead, buf: &mut Vec<u8>) -> std::io::Result<Option<bool>> {
    buf.clear();
    let mut too_long = false;
    let mut any = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(any.then_some(!too_long));
        }
        any = true;
        let (chunk, done) = match available.iter().position(|&b| b == b'\n') {
            Some(i) => (&available[..i], Some(i + 1)),
            None => (available, None),
        };
        if !too_long {
            if buf.len() + chunk.len() > MAX_LINE_BYTES {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(chunk);
            }
        }
        let consumed = done.unwrap_or(available.len());
        reader.consume(consumed);
        if done.is_some() {
            return Ok(Some(!too_long));
        }
    }
}

/// Every string longer than [`MAX_STRING_CHARS`] is cut, saying how long it was.
fn clip(v: &Json) -> Json {
    match v {
        Json::String(s) if s.chars().count() > MAX_STRING_CHARS => json!({
            "truncated_chars": s.chars().count(),
            "start": s.chars().take(MAX_STRING_CHARS).collect::<String>(),
        }),
        Json::Array(a) => Json::Array(a.iter().map(clip).collect()),
        Json::Object(o) => Json::Object(o.iter().map(|(k, v)| (k.clone(), clip(v))).collect()),
        other => other.clone(),
    }
}

/// A `S:L` cursor: source index and line number (both from 0).
fn parse_cursor(cursor: Option<&str>) -> CapabilityResult<(usize, u64)> {
    let Some(c) = cursor else { return Ok((0, 0)) };
    let (s, l) = c
        .split_once(':')
        .ok_or_else(|| invalid("a cursor is `source:line`, as a previous answer returned it"))?;
    let s = s.parse().map_err(|_| invalid("bad cursor"))?;
    let l = l.parse().map_err(|_| invalid("bad cursor"))?;
    Ok((s, l))
}

/// Walks the lines of `file` in every source from `cursor`, giving each parsed line to
/// `visit`, until `visit` says stop. A line `may_match` rejects is not parsed: it must reject
/// only lines `visit` would skip. Returns the cursor to continue from (`None` when every line
/// was seen) and the count of oversized or unparsable lines skipped.
fn walk(
    run_dir: &Path,
    file: &str,
    cursor: (usize, u64),
    may_match: impl Fn(&[u8]) -> bool,
    mut visit: impl FnMut(usize, u64, Json) -> bool,
) -> CapabilityResult<(Option<String>, u64)> {
    let dirs = source_dirs(run_dir)?;
    let mut skipped = 0u64;
    let mut buf = Vec::new();
    for (index, dir) in dirs.iter().enumerate().skip(cursor.0) {
        let Ok(f) = File::open(dir.join(file)) else {
            continue;
        };
        let mut reader = BufReader::new(f);
        let start = if index == cursor.0 { cursor.1 } else { 0 };
        let mut line = 0u64;
        while let Some(complete) =
            read_line(&mut reader, &mut buf).map_err(|_| unavailable("a run file is unreadable"))?
        {
            let this = line;
            line += 1;
            if this < start {
                continue;
            }
            if !complete {
                skipped += 1;
                continue;
            }
            if !may_match(&buf) {
                continue;
            }
            let Ok(value) = serde_json::from_slice::<Json>(&buf) else {
                skipped += 1;
                continue;
            };
            if !visit(index, this, value) {
                return Ok((Some(format!("{index}:{}", this + 1)), skipped));
            }
        }
    }
    Ok((None, skipped))
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "Info" => 0,
        "Low" => 1,
        "Medium" => 2,
        "High" => 3,
        "Critical" => 4,
        _ => 0,
    }
}

/// `findings`: every finding at or above `min_severity`, a page from `cursor`.
pub(crate) fn findings(
    run_dir: &Path,
    min_severity: Option<&str>,
    cursor: Option<&str>,
    limit: u64,
) -> CapabilityResult<Json> {
    let min = match min_severity {
        None => 0,
        Some(s @ ("Info" | "Low" | "Medium" | "High" | "Critical")) => severity_rank(s),
        Some(_) => {
            return Err(invalid(
                "min_severity is Info, Low, Medium, High or Critical",
            ))
        }
    };
    let mut items = Vec::new();
    let mut size = 0usize;
    let (next, skipped) = walk(
        run_dir,
        "findings.jsonl",
        parse_cursor(cursor)?,
        |_| true,
        |source, line, f| {
            let severity = f["severity"].as_str().unwrap_or("");
            if severity_rank(severity) < min {
                return true;
            }
            if items.len() as u64 >= limit || (!items.is_empty() && size >= MAX_ANSWER_BYTES) {
                return false;
            }
            let mut item = json!({
                "cursor": format!("{source}:{line}"),
                "source": source,
                "severity": severity,
                "category": f["category"],
                "title": untrusted(clip(&f["title"])),
            });
            for key in ["description", "source_artifact", "related_data", "metadata"] {
                if !f[key].is_null() {
                    item[key] = untrusted(clip(&f[key]));
                }
            }
            if !f["timestamp"].is_null() {
                item["timestamp"] = f["timestamp"].clone();
            }
            size += item.to_string().len();
            items.push(item);
            true
        },
    )?;
    // The walk stopped on the first finding that did not fit, so `next` resumes at it.
    let next = next.map(|c| step_back(&c));
    Ok(json!({"findings": items, "next_cursor": next, "skipped_lines": skipped}))
}

/// A walk that stopped returns the line after the one it declined; resume at that line.
fn step_back(cursor: &str) -> String {
    match cursor.split_once(':') {
        Some((s, l)) => match l.parse::<u64>() {
            Ok(l) => format!("{s}:{}", l.saturating_sub(1)),
            Err(_) => cursor.to_string(),
        },
        None => cursor.to_string(),
    }
}

/// What `records` keeps.
pub(crate) struct RecordFilter {
    /// `artifact.name`, exactly.
    pub artifact: Option<String>,
    /// `@timestamp` in UTC seconds, inclusive. A record without one is left out when set.
    pub from: Option<i64>,
    pub to: Option<i64>,
    /// A case-insensitive substring of any string value in the record.
    pub contains: Option<String>,
}

fn any_string(v: &Json, needle: &str) -> bool {
    match v {
        Json::String(s) => s.to_lowercase().contains(needle),
        Json::Array(a) => a.iter().any(|x| any_string(x, needle)),
        Json::Object(o) => o.values().any(|x| any_string(x, needle)),
        _ => false,
    }
}

/// A cheap test on a raw timeline line that rejects only lines that cannot match, so most
/// lines of a filtered read are never parsed. A string value is written into the line verbatim
/// unless it holds a character JSON escapes, so:
/// - the artifact, written as a JSON string, must appear in the line;
/// - a `contains` needle with no `"`, `\` or control character must appear in the lowercased
///   line (lowercased the same way the values are: ASCII lines byte by byte, others with
///   `to_lowercase`). A needle with one of those characters is not prefiltered.
struct Prefilter {
    artifact: Option<String>,
    needle: Option<String>,
    lowered: std::cell::RefCell<Vec<u8>>,
}

impl Prefilter {
    fn new(artifact: Option<&str>, needle: Option<&str>) -> Self {
        let verbatim = |n: &&str| !n.chars().any(|c| c == '"' || c == '\\' || c.is_control());
        Prefilter {
            artifact: artifact.map(|a| Json::String(a.to_string()).to_string()),
            needle: needle.filter(verbatim).map(String::from),
            lowered: std::cell::RefCell::new(Vec::new()),
        }
    }

    fn may_match(&self, raw: &[u8]) -> bool {
        let Ok(line) = std::str::from_utf8(raw) else {
            return true;
        };
        if let Some(a) = &self.artifact {
            if !line.contains(a.as_str()) {
                return false;
            }
        }
        let Some(n) = &self.needle else { return true };
        if line.is_ascii() {
            let mut lowered = self.lowered.borrow_mut();
            lowered.clear();
            lowered.extend(raw.iter().map(u8::to_ascii_lowercase));
            std::str::from_utf8(&lowered).map_or(true, |l| l.contains(n.as_str()))
        } else {
            line.to_lowercase().contains(n.as_str())
        }
    }
}

/// `records`: timeline records that match `filter`, a page from `cursor`.
pub(crate) fn records(
    run_dir: &Path,
    filter: &RecordFilter,
    cursor: Option<&str>,
    limit: u64,
) -> CapabilityResult<Json> {
    let needle = filter.contains.as_ref().map(|c| c.to_lowercase());
    let prefilter = Prefilter::new(filter.artifact.as_deref(), needle.as_deref());
    let mut items = Vec::new();
    let mut size = 0usize;
    let (next, skipped) = walk(
        run_dir,
        "timeline.jsonl",
        parse_cursor(cursor)?,
        |raw| prefilter.may_match(raw),
        |source, line, v| {
            let record = &v["record"];
            let artifact = record["artifact.name"].as_str();
            if filter
                .artifact
                .as_deref()
                .is_some_and(|want| artifact != Some(want))
            {
                return true;
            }
            let ts = record["@timestamp"]["utc_seconds"].as_i64();
            if filter.from.is_some() || filter.to.is_some() {
                let Some(t) = ts else { return true };
                if filter.from.is_some_and(|f| t < f) || filter.to.is_some_and(|to| t > to) {
                    return true;
                }
            }
            if needle.as_deref().is_some_and(|n| !any_string(record, n)) {
                return true;
            }
            if items.len() as u64 >= limit || (!items.is_empty() && size >= MAX_ANSWER_BYTES) {
                return false;
            }
            let item = json!({
                "cursor": format!("{source}:{line}"),
                "source": source,
                "artifact": artifact,
                "timestamp": ts,
                "confidence": v["confidence"],
                "record": untrusted(clip(record)),
            });
            size += item.to_string().len();
            items.push(item);
            true
        },
    )?;
    let next = next.map(|c| step_back(&c));
    Ok(json!({"records": items, "next_cursor": next, "skipped_lines": skipped}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_bounded_and_long_ones_skipped() {
        let long = "x".repeat(MAX_LINE_BYTES + 10);
        let text = format!("a\n{long}\nb");
        let mut r = BufReader::with_capacity(64, text.as_bytes());
        let mut buf = Vec::new();
        assert_eq!(read_line(&mut r, &mut buf).unwrap(), Some(true));
        assert_eq!(buf, b"a");
        assert_eq!(read_line(&mut r, &mut buf).unwrap(), Some(false));
        assert!(buf.is_empty());
        assert_eq!(read_line(&mut r, &mut buf).unwrap(), Some(true));
        assert_eq!(buf, b"b");
        assert_eq!(read_line(&mut r, &mut buf).unwrap(), None);
    }

    #[test]
    fn the_prefilter_never_rejects_a_line_that_matches() {
        let line = br#"{"record":{"artifact.name":"Windows::MFT","file.path":"C:\\Users\\Bob\\PowerShell.exe","k":"\u212a"}}"#;
        let p = |a: Option<&str>, n: Option<&str>| Prefilter::new(a, n).may_match(line);
        assert!(p(Some("Windows::MFT"), None));
        assert!(!p(Some("Windows::Prefetch"), None));
        assert!(p(None, Some("powershell")));
        assert!(!p(None, Some("cmd.exe")));
        // Escaped in the line: not prefiltered, so never wrongly rejected.
        assert!(p(None, Some("users\\bob")));
        assert!(p(None, Some("\"x")));
        // Non-ASCII lines lowercase like the values do.
        let kelvin = "{\"record\":{\"k\":\"\u{212a}elvin\"}}";
        assert!(Prefilter::new(None, Some("kelvin")).may_match(kelvin.as_bytes()));
    }

    #[test]
    fn strings_are_clipped_and_cursors_parse() {
        let v = clip(&json!({"a": "y".repeat(MAX_STRING_CHARS + 1)}));
        assert_eq!(v["a"]["truncated_chars"], json!(MAX_STRING_CHARS + 1));
        assert_eq!(parse_cursor(Some("1:20")).unwrap(), (1, 20));
        assert!(parse_cursor(Some("x")).is_err());
        assert_eq!(step_back("0:5"), "0:4");
    }
}
