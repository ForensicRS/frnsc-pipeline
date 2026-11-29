//! Checks a plan against what this build can run, before any evidence is touched.

use std::collections::BTreeSet;

use forensic_rs::prelude::*;

use super::model::{Plan, Selector};
use crate::analyzers::ExecutionCorrelator;
use crate::catalog::Catalog;
use crate::kb;

/// Every analyzer a plan can name, fresh.
pub fn analyzers() -> Vec<Box<dyn Analyzer>> {
    vec![Box::new(ExecutionCorrelator::new())]
}

/// The names of [`analyzers`], sorted.
pub fn analyzer_names() -> Vec<String> {
    let mut names: Vec<String> = analyzers().iter().map(|a| a.name().to_string()).collect();
    names.sort();
    names
}

/// Why a parser cannot be planned, or `None` when it can. A parser is plannable when it declares
/// the ForensicArtifacts definitions it reads: those are what a lock resolves and what a locked
/// run lets it open.
pub fn not_plannable(descriptor: &ParserDescriptor) -> Option<&'static str> {
    if kb::artifact_requirements(descriptor).next().is_none() {
        Some("declares no ForensicArtifacts definition, so a lock cannot name its inputs")
    } else {
        None
    }
}

/// Every problem with `plan`, in plan order; empty when it can be locked. Checks that each
/// parser exists and is plannable and appears once, that each selector names a definition the
/// knowledge base has and the parser declares, and that each analyzer exists.
pub fn validate(plan: &Plan, catalog: &Catalog, kb_catalog: &dyn ArtifactCatalog) -> Vec<String> {
    let mut problems = Vec::new();
    let registry = match catalog.parser_registry() {
        Ok(registry) => registry,
        Err(e) => return vec![format!("the parser catalog is inconsistent: {e}")],
    };
    if plan.tasks.is_empty() {
        problems.push("the plan has no task".to_string());
    }
    let mut seen = BTreeSet::new();
    for (index, task) in plan.tasks.iter().enumerate() {
        let at = format!("tasks[{index}] ({})", task.parser);
        if !seen.insert(task.parser.as_str()) {
            problems.push(format!("{at}: the parser appears more than once"));
        }
        let Some(parser) = registry.get(&task.parser) else {
            problems.push(format!("{at}: no such parser"));
            continue;
        };
        if let Some(why) = not_plannable(parser.descriptor()) {
            problems.push(format!("{at}: not plannable yet: {why}"));
            continue;
        }
        if task.select.is_empty() {
            problems.push(format!("{at}: selects nothing"));
        }
        // Compared by canonical name, so an alias in the plan matches the declared name.
        let declared: BTreeSet<&str> = kb::artifact_requirements(parser.descriptor())
            .map(|name| kb_catalog.get(name).map_or(name, |d| d.name.as_ref()))
            .collect();
        let mut selected = BTreeSet::new();
        for selector in &task.select {
            let Selector::Definition(name) = selector;
            let Some(definition) = kb_catalog.get(name) else {
                problems.push(format!(
                    "{at}: {name} is not a definition of the knowledge base"
                ));
                continue;
            };
            let canonical: &str = definition.name.as_ref();
            if !declared.contains(canonical) {
                problems.push(format!(
                    "{at}: the parser does not read {name}; it declares {}",
                    declared.iter().copied().collect::<Vec<_>>().join(", ")
                ));
            }
            if !selected.insert(canonical) {
                problems.push(format!("{at}: {name} is selected more than once"));
            }
        }
    }
    let known = analyzer_names();
    let mut analyzers_seen = BTreeSet::new();
    for name in &plan.analyzers {
        if !known.contains(name) {
            problems.push(format!(
                "analyzer {name}: no such analyzer (known: {})",
                known.join(", ")
            ));
        }
        if !analyzers_seen.insert(name) {
            problems.push(format!("analyzer {name}: named more than once"));
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::super::model::{Task, PLAN_VERSION};
    use super::*;

    fn plan(tasks: Vec<Task>, analyzers: &[&str]) -> Plan {
        Plan {
            plan_version: PLAN_VERSION,
            tasks,
            analyzers: analyzers.iter().map(|a| a.to_string()).collect(),
        }
    }

    fn task(parser: &str, definitions: &[&str]) -> Task {
        Task {
            parser: parser.into(),
            select: definitions
                .iter()
                .map(|d| Selector::Definition(d.to_string()))
                .collect(),
        }
    }

    fn problems(plan: &Plan) -> Vec<String> {
        validate(plan, &Catalog::standard(), &frnsc_artifacts::CATALOG)
    }

    #[test]
    fn the_initial_plan_is_valid() {
        let plan = Plan::init(&Catalog::standard()).unwrap();
        assert_eq!(problems(&plan), Vec::<String>::new());
    }

    #[test]
    fn a_narrowed_plan_is_valid() {
        let plan = plan(
            vec![task("windows.evtx", &["WindowsXMLEventLogSecurity"])],
            &["execution_correlator"],
        );
        assert_eq!(problems(&plan), Vec::<String>::new());
    }

    #[test]
    fn every_kind_of_mistake_is_reported() {
        let plan = plan(
            vec![
                task("no.such.parser", &["WindowsXMLEventLogSecurity"]),
                task("windows.evtx", &["NoSuchDefinition"]),
                task("windows.evtx", &["WindowsAMCacheHveFile"]),
                task("windows.amcache", &[]),
            ],
            &["no_such_analyzer"],
        );
        let found = problems(&plan).join("\n");
        for expected in [
            "tasks[0] (no.such.parser): no such parser",
            "tasks[1] (windows.evtx): NoSuchDefinition is not a definition",
            "tasks[2] (windows.evtx): the parser appears more than once",
            "tasks[2] (windows.evtx): the parser does not read WindowsAMCacheHveFile",
            "tasks[3] (windows.amcache): selects nothing",
            "analyzer no_such_analyzer: no such analyzer",
        ] {
            assert!(
                found.contains(expected),
                "missing {expected:?} in:\n{found}"
            );
        }
    }

    #[test]
    fn a_parser_without_declared_definitions_is_not_plannable() {
        let found = problems(&plan(vec![task("core.container_inventory", &["X"])], &[])).join("\n");
        assert!(found.contains("not plannable yet"), "{found}");
    }
}
