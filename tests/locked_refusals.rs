//! What a locked run does about the files its lock leaves out: a parser that finds its files in
//! the inventory is never offered them, one that finds them another way is refused and reported,
//! and neither is a loss.

mod common;

use std::path::Path;

use common::{lock_of, run_lock_into, security_plan, TempDir, LOGS};
use frnsc_pipeline::fixtures::{custom_destinations, shell_link};
use frnsc_pipeline::plan::model::{Plan, Selector, Task, PLAN_VERSION};
use frnsc_pipeline::run::{RunSummary, SourceSummary};

const WINDOWS: &str = "Users/alice/AppData/Roaming/Microsoft/Windows";
/// More than the errors a run keeps, as is `ROTATED_LOGS`.
const START_MENU_LINKS: usize = 150;
const ROTATED_LOGS: usize = 150;

fn shell_plan() -> Plan {
    let task = |parser: &str, definitions: [&str; 2]| Task {
        parser: parser.into(),
        select: definitions
            .map(|name| Selector::Definition(name.into()))
            .to_vec(),
    };
    Plan {
        plan_version: PLAN_VERSION,
        tasks: vec![
            task(
                "windows.lnk",
                ["WindowsUserRecentFiles", "WindowsStartupFolders"],
            ),
            task(
                "windows.jumplists",
                [
                    "WindowsUserAutomaticDestinationsJumpLists",
                    "WindowsUserCustomDestinationsJumpLists",
                ],
            ),
        ],
        analyzers: vec![],
    }
}

/// One link in Recent, one in Startup, many in the Start Menu, a Jump List in its place and one
/// on the Desktop; then locked and run. `recent` is the content of the link in Recent. Returns
/// the summary and the source's `findings.jsonl`.
fn locked_run(name: &str, recent: &[u8]) -> (RunSummary, String) {
    let dir = TempDir::new(name);
    let (c, work, out) = (
        dir.path().join("case").join("C"),
        dir.path().join("work"),
        dir.path().join("out"),
    );
    let put = |path: String, bytes: &[u8]| {
        let path = c.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    };
    std::fs::create_dir_all(c.join("Windows")).unwrap();
    let link = shell_link("notes.txt");
    let list = custom_destinations(std::slice::from_ref(&link));
    put(format!("{WINDOWS}/Recent/notes.lnk"), recent);
    put(
        format!("{WINDOWS}/Start Menu/Programs/Startup/run.lnk"),
        &link,
    );
    for i in 0..START_MENU_LINKS {
        put(
            format!("{WINDOWS}/Start Menu/Programs/app{i:03}.lnk"),
            &link,
        );
    }
    put(
        format!("{WINDOWS}/Recent/CustomDestinations/1.customDestinations-ms"),
        &list,
    );
    put("Users/alice/Desktop/2.customDestinations-ms".into(), &list);

    let c: &Path = &c;
    let summary = run_lock_into(&lock_of(&shell_plan(), c, &work), c, &out);
    let findings = output(&out, &summary.sources[0], "findings.jsonl");
    (summary, findings)
}

fn output(out: &Path, source: &SourceSummary, file: &str) -> String {
    std::fs::read_to_string(out.join(&source.dir).join(file)).unwrap()
}

#[test]
fn files_outside_the_lock_are_not_offered_and_only_counted() {
    let (summary, findings) = locked_run("refusals-clean", &shell_link("notes.txt"));
    let source = &summary.sources[0];
    assert_eq!(source.records, 3, "{:?}", source.errors);
    let lock = source.lock.as_ref().unwrap();
    assert_eq!(lock.denied_total, 0, "{:?}", lock.denied);
    assert!(!findings.contains("ReadOutsideLock"), "{findings}");
    assert_eq!(source.errors_total, 0, "{:?}", source.errors);
    assert_eq!(summary.losses.total, 0, "{:?}", summary.losses);

    // The analyst still learns that they are there, and of what kind.
    assert_eq!(lock.not_offered.files, START_MENU_LINKS as u64 + 1);
    let by_format: Vec<(&str, u64)> = lock
        .not_offered
        .by_format
        .iter()
        .map(|(name, n)| (name.as_str(), *n))
        .collect();
    assert_eq!(
        by_format,
        [
            ("frnsc-shell-custom-destinations", 1),
            ("frnsc-shell-lnk", START_MENU_LINKS as u64),
        ]
    );
    // The inventory written out is the source's whole one.
    assert_eq!(source.inventory.files, START_MENU_LINKS as u64 + 4);
}

/// The Linux parsers search the filesystem itself, not the inventory.
#[test]
fn a_parser_that_strays_outside_the_lock_is_refused_and_reported() {
    let dir = TempDir::new("refusals-stray");
    let (root, work, out) = (
        dir.path().join("case").join("root"),
        dir.path().join("work"),
        dir.path().join("out"),
    );
    let put = |path: String, bytes: &[u8]| {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    };
    let line = b"Jan  2 03:04:05 host sshd[1]: hello\n";
    put("var/log/auth.log".into(), line);
    for i in 0..ROTATED_LOGS {
        put(format!("var/log/syslog.{i:03}"), line);
    }
    let plan = Plan {
        plan_version: PLAN_VERSION,
        tasks: vec![Task {
            parser: "linux.syslog".into(),
            select: vec![Selector::Definition("LinuxAuthLogs".into())],
        }],
        analyzers: vec![],
    };
    let summary = run_lock_into(&lock_of(&plan, &root, &work), &root, &out);
    let source = &summary.sources[0];
    assert_eq!(source.records, 1, "{:?}", source.errors);
    let lock = source.lock.as_ref().unwrap();
    assert_eq!(lock.denied_total, ROTATED_LOGS as u64);
    assert_eq!(lock.denied.len(), 100);
    assert_eq!(lock.denied[0], "var/log/syslog.000");
    let findings = output(&out, source, "findings.jsonl");
    assert_eq!(findings.matches("ReadOutsideLock").count(), 1, "{findings}");
    // More refusals than the errors a run keeps, and none is an error or a loss.
    assert_eq!(source.errors_total, 0, "{:?}", source.errors);
    assert_eq!(summary.losses.total, 0, "{:?}", summary.losses);
}

/// The plan asks for the Security log, which only a folder of exports holds; the System log, at
/// its normal location, was not asked for and must not keep the parser from the exported one.
#[test]
fn a_file_locked_by_name_is_read_although_another_is_at_its_location() {
    let dir = TempDir::new("refusals-by-name");
    let (c, work, out) = (
        dir.path().join("case").join("C"),
        dir.path().join("work"),
        dir.path().join("out"),
    );
    for (folder, channel) in [("exports", "Security"), (LOGS, "System")] {
        std::fs::create_dir_all(c.join(folder)).unwrap();
        std::fs::write(
            c.join(folder).join(format!("{channel}.evtx")),
            frnsc_winevt::fixtures::evtx_file(channel),
        )
        .unwrap();
    }
    let lock = lock_of(&security_plan(), &c, &work);
    assert_eq!(
        lock.sources[0].tasks[0].inputs[0].path,
        "exports/Security.evtx"
    );
    let summary = run_lock_into(&lock, &c, &out);
    let source = &summary.sources[0];
    assert!(source.records > 0, "{:?}", source.errors);
    assert_eq!(source.lock.as_ref().unwrap().denied_total, 0);
    let timeline = output(&out, source, "timeline.jsonl");
    assert!(timeline.contains("file_name"), "{timeline}");
}

#[test]
fn a_damaged_file_in_the_lock_is_still_a_loss() {
    let (summary, _) = locked_run("refusals-damaged", &[7u8; 128]);
    let source = &summary.sources[0];
    assert_eq!(source.records, 2, "{:?}", source.errors);
    assert_eq!(source.errors_total, 1, "{:?}", source.errors);
    assert!(
        source.errors[0].contains("notes.lnk"),
        "{:?}",
        source.errors
    );
    assert_eq!(summary.losses.total, 1, "{:?}", summary.losses);
}
