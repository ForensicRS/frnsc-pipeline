//! The plan: what to run, named the way an analyst and the parsers already name it.

use std::collections::{BTreeMap, BTreeSet};

use forensic_rs::capabilities::{CapabilityValue, ValueSchema, ValueType};
use forensic_rs::prelude::*;
use serde::{Deserialize, Serialize};

use super::plan_error;
use crate::catalog::Catalog;
use crate::kb;

/// Bumped whenever a field changes meaning.
pub const PLAN_VERSION: u32 = 1;

/// What to run. It names parsers, ForensicArtifacts definitions and analyzers, never a path or
/// a piece of evidence: a lock resolves it for one case.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub plan_version: u32,
    /// One task per parser; each parser appears at most once.
    pub tasks: Vec<Task>,
    /// Analyzers to run over the tasks' records, by name (may be empty). Required, like every
    /// field, so the plan's own JSON and its parsed form have the same digest.
    pub analyzers: Vec<String>,
}

/// One parser over the files its selectors locate in each source.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Task {
    /// The parser's id (`frnsc-pipeline catalog` lists them).
    pub parser: String,
    /// What it reads. Every selector must be one the parser declares.
    pub select: Vec<Selector>,
}

/// What a task reads. v1 has one kind; a format or an explicit path needs a way to hand a
/// parser its inputs, which parsers do not have yet (they locate their own files by
/// definition).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Selector {
    /// A ForensicArtifacts definition or group, by name or alias
    /// (`WindowsXMLEventLogSecurity`).
    Definition(String),
}

impl Plan {
    /// Parses a plan, rejecting unknown fields and a version this build does not speak. It
    /// does not check the plan against the catalog: that is [`super::validate::validate`].
    pub fn from_json(text: &str) -> ForensicResult<Plan> {
        let plan: Plan =
            serde_json::from_str(text).map_err(|e| plan_error(format!("invalid plan: {e}")))?;
        if plan.plan_version != PLAN_VERSION {
            return Err(plan_error(format!(
                "plan_version {} is not supported (this build reads {PLAN_VERSION})",
                plan.plan_version
            )));
        }
        Ok(plan)
    }

    /// The plan as pretty JSON with a trailing newline, for a file a person reviews.
    pub fn to_json(&self) -> String {
        let mut text = serde_json::to_string_pretty(self).expect("a plan always serializes");
        text.push('\n');
        text
    }

    /// `sha256:<hex>` of the plan's canonical JSON (`frnsc_plan::canonical`, a strict subset
    /// of RFC 8785): whitespace and member order do not change it, and any program can recompute
    /// it from the plan file alone (`frnsc_plan::canonical::digest_json`).
    pub fn digest(&self) -> String {
        let value = serde_json::to_value(self).expect("a plan always serializes");
        // Only strings, arrays, objects and a u32: always inside the canonical subset.
        frnsc_plan::canonical::digest(&value).expect("a plan is always canonicalizable")
    }

    /// Every parser that can be planned, with every definition it declares, plus every analyzer.
    /// A starting point to cut down, not a recommendation.
    pub fn init(catalog: &Catalog) -> ForensicResult<Plan> {
        let registry = catalog.parser_registry()?;
        let mut tasks = Vec::new();
        for id in registry.ids() {
            let Some(parser) = registry.get(id) else {
                continue;
            };
            let declared: BTreeSet<String> = kb::artifact_requirements(parser.descriptor())
                .map(str::to_string)
                .collect();
            if declared.is_empty() {
                continue;
            }
            tasks.push(Task {
                parser: id.to_string(),
                select: declared.into_iter().map(Selector::Definition).collect(),
            });
        }
        Ok(Plan {
            plan_version: PLAN_VERSION,
            tasks,
            analyzers: super::validate::analyzer_names(),
        })
    }

    /// The plan's shape as a [`ValueSchema`]; [`ValueSchema::to_json_schema`] turns it into the
    /// JSON Schema an AI is given to propose a plan.
    pub fn schema() -> ValueSchema {
        let text = ValueSchema::Type(ValueType::Text);
        let selector = ValueSchema::from(
            ValueSchema::object()
                .property(
                    "definition",
                    text.clone().description(
                        "A ForensicArtifacts definition or group the parser declares, by name \
                         or alias",
                    ),
                )
                .required("definition"),
        )
        .description("What the task reads");
        let task = ValueSchema::from(
            ValueSchema::object()
                .property(
                    "parser",
                    text.clone()
                        .description("A parser id from `frnsc-pipeline catalog`; at most once"),
                )
                .property("select", ValueSchema::array(selector))
                .required("parser")
                .required("select"),
        )
        .description("One parser over the files its selectors locate in each source");
        ValueSchema::from(
            ValueSchema::object()
                .property(
                    "plan_version",
                    ValueSchema::Type(ValueType::Integer)
                        .one_of([CapabilityValue::U64(u64::from(PLAN_VERSION))])
                        .description("The plan format version"),
                )
                .property("tasks", ValueSchema::array(task))
                .property(
                    "analyzers",
                    ValueSchema::array(
                        text.one_of(
                            super::validate::analyzer_names()
                                .into_iter()
                                .map(|name| CapabilityValue::Text(text_owned(name))),
                        ),
                    )
                    .description("Analyzers to run over the tasks' records (may be empty)"),
                )
                .required("plan_version")
                .required("tasks")
                .required("analyzers"),
        )
        .description("A forensic-rs plan: parsers over ForensicArtifacts definitions")
    }
}

/// A JSON value as a [`CapabilityValue`], so a JSON document can be checked against a
/// [`ValueSchema`]. Integers stay integers; `null` is `Null`.
pub fn json_to_value(value: &serde_json::Value) -> CapabilityValue {
    match value {
        serde_json::Value::Null => CapabilityValue::Null,
        serde_json::Value::Bool(b) => CapabilityValue::Bool(*b),
        serde_json::Value::Number(n) => match (n.as_u64(), n.as_i64(), n.as_f64()) {
            (Some(u), _, _) => CapabilityValue::U64(u),
            (_, Some(i), _) => CapabilityValue::I64(i),
            (_, _, Some(f)) => CapabilityValue::F64(f),
            _ => CapabilityValue::Null,
        },
        serde_json::Value::String(s) => CapabilityValue::Text(text_owned(s.clone())),
        serde_json::Value::Array(items) => {
            CapabilityValue::Array(items.iter().map(json_to_value).collect())
        }
        serde_json::Value::Object(map) => CapabilityValue::Object(
            map.iter()
                .map(|(k, v)| (text_owned(k.clone()), json_to_value(v)))
                .collect::<BTreeMap<_, _>>(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plan_round_trips_and_its_digest_ignores_whitespace() {
        let plan = Plan {
            plan_version: PLAN_VERSION,
            tasks: vec![Task {
                parser: "windows.evtx".into(),
                select: vec![Selector::Definition("WindowsXMLEventLogSecurity".into())],
            }],
            analyzers: vec![],
        };
        let text = plan.to_json();
        assert!(
            text.contains(r#""definition": "WindowsXMLEventLogSecurity""#),
            "{text}"
        );
        let back = Plan::from_json(&text).unwrap();
        assert_eq!(back, plan);
        let compact = serde_json::to_string(&plan).unwrap();
        assert_eq!(Plan::from_json(&compact).unwrap().digest(), plan.digest());
        // The digest is the canonical JSON's, so the plan file alone gives it too.
        assert_eq!(
            frnsc_plan::canonical::digest_json(text.as_bytes()).unwrap(),
            plan.digest()
        );
    }

    #[test]
    fn unknown_fields_and_versions_are_rejected() {
        let extra = r#"{"plan_version":1,"tasks":[],"analyzers":[],"paths":["/etc"]}"#;
        assert!(Plan::from_json(extra).is_err());
        let selector = r#"{"plan_version":1,"tasks":[{"parser":"p","select":[{"path":"/x"}]}]}"#;
        assert!(Plan::from_json(selector).is_err());
        let version = r#"{"plan_version":2,"tasks":[]}"#;
        assert!(Plan::from_json(version).is_err());
    }

    #[test]
    fn the_initial_plan_matches_its_own_schema() {
        let plan = Plan::init(&Catalog::standard()).unwrap();
        assert!(!plan.tasks.is_empty());
        let json: serde_json::Value = serde_json::from_str(&plan.to_json()).unwrap();
        Plan::schema().validate(&json_to_value(&json)).unwrap();
        let bad: serde_json::Value =
            serde_json::from_str(r#"{"plan_version":1,"tasks":[{"parser":"p"}]}"#).unwrap();
        assert!(Plan::schema().validate(&json_to_value(&bad)).is_err());
    }
}
