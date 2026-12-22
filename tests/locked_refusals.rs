//! A locked run of a parser that lists every file of its kind: what the lock leaves out is
//! refused, and however many refusals there are, none is a loss.

mod common;

use std::path::Path;

use common::{lock_of, run_lock_into, TempDir};
use frnsc_pipeline::fixtures::{custom_destinations, shell_link};
use frnsc_pipeline::plan::model::{Plan, Selector, Task, PLAN_VERSION};
use frnsc_pipeline::run::RunSummary;

const WINDOWS: &str = "Users/alice/AppData/Roaming/Microsoft/Windows";
/// More than the errors a run keeps.
const START_MENU_LINKS: usize = 150;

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
/// on the Desktop; then locked and run. `recent` is the content of the link in Recent.
fn locked_run(name: &str, recent: &[u8]) -> RunSummary {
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
    run_lock_into(&lock_of(&shell_plan(), c, &work), c, &out)
}

#[test]
fn refusals_past_the_kept_errors_are_not_losses() {
    let summary = locked_run("refusals-clean", &shell_link("notes.txt"));
    let source = &summary.sources[0];
    assert_eq!(source.records, 3, "{:?}", source.errors);
    let denied = source.lock.as_ref().unwrap().denied_total;
    assert_eq!(denied, START_MENU_LINKS as u64 + 1);
    assert_eq!(source.errors_total, 0, "{:?}", source.errors);
    assert_eq!(summary.losses.total, 0, "{:?}", summary.losses);
}

#[test]
fn a_damaged_file_among_refusals_is_still_a_loss() {
    let summary = locked_run("refusals-damaged", &[7u8; 128]);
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
