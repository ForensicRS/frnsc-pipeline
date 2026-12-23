//! The frnsc-winfiles parsers in the two places the pipeline differs from a plain triage folder:
//! a locked run, and a disk image, whose volume is not presented as `C:`.

mod common;

use std::path::Path;
use std::sync::Arc;

use common::{lock_of, run_lock_into, TempDir};
use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;
use forensic_rs::prelude::*;
use frnsc_ntfs::fixtures::volume::{VolumeBuilder, ROOT};
use frnsc_pipeline::catalog::Catalog;
use frnsc_pipeline::evidence;
use frnsc_pipeline::fixtures::{recycle_i, scheduled_task};
use frnsc_pipeline::plan::model::{Plan, Selector, Task, PLAN_VERSION};
use frnsc_pipeline::run::{run, RunOptions};

const BIN: &str = "$Recycle.Bin/S-1-5-21-1-2-3-1001";
const PSREADLINE: &str = "Users/alice/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine";

/// Every output of a source, joined.
fn outputs(dir: &Path) -> String {
    let mut all = String::new();
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        // The inventory names every file, read or not.
        if path.is_file() && !path.ends_with("inventory.jsonl") {
            all.push_str(&String::from_utf8_lossy(&std::fs::read(path).unwrap()));
        }
    }
    all
}

fn plan(tasks: &[(&str, &str)]) -> Plan {
    Plan {
        plan_version: PLAN_VERSION,
        tasks: tasks
            .iter()
            .map(|(parser, definition)| Task {
                parser: (*parser).into(),
                select: vec![Selector::Definition((*definition).into())],
            })
            .collect(),
        analyzers: vec![],
    }
}

#[test]
fn a_locked_run_reads_the_bin_and_the_console_history_only() {
    let dir = TempDir::new("winfiles-locked");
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
    put(format!("{BIN}/$IAAAAAA.txt"), &recycle_i(r"C:\kept.txt"));
    put(format!("{BIN}/$RAAAAAA.txt"), b"content");
    put(format!("{BIN}/$IBBBBBB.txt"), &recycle_i(r"C:\gone.txt"));
    put(
        format!("{PSREADLINE}/ConsoleHost_history.txt"),
        b"Get-Console\r\n",
    );
    put(
        format!("{PSREADLINE}/Visual Studio Code Host_history.txt"),
        b"Get-Editor\r\n",
    );

    let plan = plan(&[
        ("windows.recyclebin", "WindowsRecycleBinMetadata"),
        ("windows.powershell.history", "WindowsPowerShellHistory"),
    ]);
    let locked = lock_of(&plan, &c, &work);
    println!("LOCK {}", locked.to_json());
    let summary = run_lock_into(&locked, &c, &out);
    let source = &summary.sources[0];
    let all = outputs(&out.join(&source.dir));
    assert_eq!(
        source.records, 3,
        "{:?}\n{:?}\n{all}",
        source.errors, source
    );
    assert!(
        all.contains("Get-Console") && !all.contains("Get-Editor"),
        "{all}"
    );
    // The content files are listed though a locked run cannot read them: only the one that is
    // really gone is reported missing.
    assert_eq!(all.matches("content_missing").count(), 1, "{all}");
    assert!(!all.contains("orphan_content"), "{all}");
    assert_eq!(source.errors_total, 0, "{:?}", source.errors);
    assert_eq!(summary.losses.total, 0, "{:?}", summary.losses);
    let lock = source.lock.as_ref().unwrap();
    assert!(lock.denied_total + lock.not_offered.files > 0);
}

#[test]
fn a_locked_run_reads_the_task_files_it_locked() {
    let dir = TempDir::new("winfiles-tasks");
    let (c, work, out) = (
        dir.path().join("case").join("C"),
        dir.path().join("work"),
        dir.path().join("out"),
    );
    let put = |path: &str, bytes: &[u8]| {
        let path = c.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    };
    put(
        "Windows/System32/Tasks/Vendor/Updater",
        &scheduled_task(r"\Vendor\Updater", r"C:\tool.exe"),
    );

    let plan = plan(&[("windows.scheduled_tasks", "WindowsScheduledTasks")]);
    let summary = run_lock_into(&lock_of(&plan, &c, &work), &c, &out);
    let source = &summary.sources[0];
    let all = outputs(&out.join(&source.dir));
    assert_eq!(source.records, 1, "{:?}", source.errors);
    assert!(all.contains("tool.exe"), "{all}");
    assert_eq!(source.lock.as_ref().unwrap().denied_total, 0, "{all}");
}

/// An image's volume is not mounted as `C:`.
#[test]
fn the_parsers_find_their_files_on_a_disk_image_volume() {
    let mut b = VolumeBuilder::new(false);
    let windows = b.dir(ROOT, "Windows");
    let system32 = b.dir(windows, "System32");
    let tasks = b.dir(system32, "Tasks");
    b.file(
        tasks,
        "Updater",
        &scheduled_task(r"\Updater", r"C:\tool.exe"),
    );
    let bin = b.dir(ROOT, "$Recycle.Bin");
    let sid = b.dir(bin, "S-1-5-21-1-2-3-1001");
    b.file(sid, "$IAAAAAA.txt", &recycle_i(r"C:\gone.txt"));
    let mut at = ROOT;
    for name in PSREADLINE.split('/') {
        at = b.dir(at, name);
    }
    b.file(at, "ConsoleHost_history.txt", b"Get-Console\r\n");

    let base: Arc<dyn FileSystem> =
        Arc::new(InMemoryVirtualFileSystem::new().with_file("volume.ntfs", b.build()));
    let catalog = Catalog::standard();
    let ev = evidence::open_image_on(&base, "volume.ntfs", &catalog, Acquisition::ImageRead);
    let out = TempDir::new("winfiles-image");
    let summary = run(
        &ev,
        &catalog,
        &RunOptions {
            out_dir: out.path().to_path_buf(),
            work_dir: None,
            host: "TEST-HOST".into(),
            parallel: false,
            workers: None,
        },
    )
    .unwrap();
    let all = outputs(&out.path().join(&summary.sources[0].dir));
    for wanted in ["gone.txt", "Get-Console", "tool.exe"] {
        assert!(all.contains(wanted), "{wanted}: {:?}", summary.sources[0]);
    }
}
