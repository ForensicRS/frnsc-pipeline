//! One case: the evidence, the case directory and its layout, and the commands the examiner
//! runs.
//!
//! ```text
//! <case>/audit.jsonl                  every access decision and tool call
//! <case>/proposals/NNN/plan.json      the proposed plan
//! <case>/proposals/NNN/prompt.txt     the task the model was given (its sha256 is approved and sealed)
//! <case>/proposals/NNN/lock.json      the plan resolved against the evidence
//! <case>/proposals/NNN/approval.json  written by the examiner (`plan approve`)
//! <case>/runs/NNN/                    the run of proposal NNN
//! <case>/runs/seal-NNN.json           written by the examiner (`plan seal`)
//! ```

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use forensic_rs::capabilities::{CapabilityError, CapabilityErrorKind, CapabilityResult};
use forensic_rs::prelude::*;
use frnsc_plan::keys::PublicKey;

use crate::catalog::Catalog;

/// The command the examiner's terminal knows the engine as.
const TOOL: &str = "frnsc-pipeline";

/// How the forensic-mode server is started.
#[derive(Debug, Clone)]
pub struct McpOptions {
    /// The evidence (a triage folder or an image), read-only.
    pub evidence: PathBuf,
    /// Where the server writes everything; created if missing, never inside the evidence.
    pub case_dir: PathBuf,
    /// The host name every lock and record carries.
    pub host: String,
    pub acquisition: Option<Acquisition>,
    /// The model proposing the plans, as the examiner declares it: MCP's `clientInfo` names the
    /// client application, not the model.
    pub ai_model: String,
    /// The approvers' public keys: a lock runs only with an approval one of them signed.
    pub trust: Vec<PathBuf>,
}

pub(crate) struct Case {
    pub evidence: PathBuf,
    pub dir: PathBuf,
    pub host: String,
    pub acquisition: Option<Acquisition>,
    pub ai_model: String,
    pub trust_files: Vec<PathBuf>,
    pub trusted: Vec<PublicKey>,
    pub catalog: Catalog,
    /// Held while a proposal or a run is numbered and written.
    pub writing: Mutex<()>,
}

impl Case {
    pub fn open(opts: McpOptions, catalog: Catalog) -> ForensicResult<Case> {
        if opts.trust.is_empty() {
            return Err(ForensicError::other(
                "mcp",
                "forensic mode needs at least one --trust approver key".to_string(),
            ));
        }
        let evidence = std::fs::canonicalize(&opts.evidence)?;
        std::fs::create_dir_all(&opts.case_dir)?;
        let dir = std::fs::canonicalize(&opts.case_dir)?;
        if dir.starts_with(&evidence) {
            return Err(ForensicError::other(
                "mcp",
                "the case directory must not be inside the evidence".to_string(),
            ));
        }
        std::fs::create_dir_all(dir.join("proposals"))?;
        std::fs::create_dir_all(dir.join("runs"))?;
        let trusted = opts
            .trust
            .iter()
            .map(|p| PublicKey::read(p))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| ForensicError::other("mcp", e.to_string()))?;
        let trust_files = opts
            .trust
            .iter()
            .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
            .collect();
        Ok(Case {
            evidence,
            dir,
            host: opts.host,
            acquisition: opts.acquisition,
            ai_model: opts.ai_model,
            trust_files,
            trusted,
            catalog,
            writing: Mutex::new(()),
        })
    }

    pub fn proposal_dir(&self, id: &str) -> PathBuf {
        self.dir.join("proposals").join(id)
    }

    pub fn run_dir(&self, id: &str) -> PathBuf {
        self.dir.join("runs").join(id)
    }

    pub fn seal_path(&self, id: &str) -> PathBuf {
        self.dir.join("runs").join(format!("seal-{id}.json"))
    }

    /// The next proposal number, one past the highest there.
    pub fn next_proposal(&self) -> ForensicResult<String> {
        let mut highest = 0u32;
        for entry in std::fs::read_dir(self.dir.join("proposals"))? {
            let name = entry?.file_name();
            if let Some(n) = name.to_str().and_then(|s| s.parse::<u32>().ok()) {
                highest = highest.max(n);
            }
        }
        Ok(format!("{:03}", highest.saturating_add(1)))
    }

    /// The `plan approve` command for proposal `id`, following the sealed run `after`.
    pub fn approve_command(&self, id: &str, after: Option<&str>) -> String {
        let p = self.proposal_dir(id);
        let mut cmd = format!(
            "{TOOL} plan approve --plan {} --lock {} --key <APPROVER.key> --ai-model {} \
             --prompt-file {}",
            sh(&p.join("plan.json")),
            sh(&p.join("lock.json")),
            sh_str(&self.ai_model),
            sh(&p.join("prompt.txt")),
        );
        if let Some(after) = after {
            cmd.push_str(&format!(" --after {}", sh(&self.seal_path(after))));
        }
        cmd.push_str(&format!(" --out {}", sh(&p.join("approval.json"))));
        cmd
    }

    /// The `plan seal` and `plan verify` commands for the run of proposal `id`.
    pub fn seal_commands(&self, id: &str) -> (String, String) {
        let p = self.proposal_dir(id);
        let (plan, lock, run, seal) = (
            sh(&p.join("plan.json")),
            sh(&p.join("lock.json")),
            sh(&self.run_dir(id)),
            sh(&self.seal_path(id)),
        );
        let trust: String = self
            .trust_files
            .iter()
            .map(|t| format!(" --trust {}", sh(t)))
            .collect();
        // A seal is signed only after the run is reproduced, through the same approval gate.
        let approvers = if trust.is_empty() {
            " --trust <APPROVER.pub>".to_string()
        } else {
            trust.clone()
        };
        let seal_cmd = format!(
            "{TOOL} plan seal --plan {plan} --lock {lock} --run {run} --key <EXAMINER.key> \
             --ai-model {} --prompt-file {} --approval {}{approvers} --evidence {} --out {seal}",
            sh_str(&self.ai_model),
            sh(&p.join("prompt.txt")),
            sh(&p.join("approval.json")),
            sh(&self.evidence),
        );
        let verify = format!(
            "{TOOL} plan verify {seal} --plan {plan} --lock {lock} --run {run} --trust \
             <EXAMINER.pub>{trust} --approval {} --evidence {}",
            sh(&p.join("approval.json")),
            sh(&self.evidence),
        );
        (seal_cmd, verify)
    }
}

/// A proposal or run id from a tool argument: 1 to 6 digits, nothing else (it becomes a path
/// component).
pub(crate) fn parse_id(id: &str) -> CapabilityResult<String> {
    if !id.is_empty() && id.len() <= 6 && id.bytes().all(|b| b.is_ascii_digit()) {
        let n: u32 = id.parse().map_err(|_| invalid("not a proposal id"))?;
        if n > 0 {
            return Ok(format!("{n:03}"));
        }
    }
    Err(invalid(format!(
        "{id:?} is not a proposal id (digits, as propose_plan returned it)"
    )))
}

pub(crate) fn invalid(message: impl Into<String>) -> CapabilityError {
    CapabilityError::new(CapabilityErrorKind::InvalidInput, message)
}

/// The name a lock records for an acquisition.
pub(crate) fn acquisition_name(a: Acquisition) -> Option<&'static str> {
    match a {
        Acquisition::ImageRead => Some("image-read"),
        Acquisition::RemoteCollection => Some("remote-collection"),
        Acquisition::LiveApi => Some("live-api"),
        Acquisition::Memory => Some("memory"),
        _ => None,
    }
}

/// The acquisition a lock names.
pub(crate) fn acquisition_of(name: &str) -> Option<Acquisition> {
    match name {
        "image-read" => Some(Acquisition::ImageRead),
        "remote-collection" => Some(Acquisition::RemoteCollection),
        "live-api" => Some(Acquisition::LiveApi),
        "memory" => Some(Acquisition::Memory),
        _ => None,
    }
}

fn sh(path: &Path) -> String {
    sh_str(&path.to_string_lossy())
}

/// `s` as one POSIX shell word.
fn sh_str(s: &str) -> String {
    let plain = !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-+:=@,".contains(&b));
    if plain {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_digits_only_and_words_are_quoted() {
        assert_eq!(parse_id("1").unwrap(), "001");
        assert_eq!(parse_id("012").unwrap(), "012");
        for bad in ["", "0", "../1", "1/2", "-1", "1234567", "1e3"] {
            assert!(parse_id(bad).is_err(), "{bad}");
        }
        assert_eq!(sh_str("/a/b-c.json"), "/a/b-c.json");
        assert_eq!(sh_str("a b"), "'a b'");
        assert_eq!(sh_str("it's"), r"'it'\''s'");
        assert_eq!(sh_str("$(x)"), "'$(x)'");
    }
}
