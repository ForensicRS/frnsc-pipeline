//! Inputs the readiness benchmark feeds every parser. Synthetic only: no real case data.
//!
//! Every corpus carries the `frnsc-artifacts` catalog, like [`crate::evidence`] does, so a
//! parser that resolves `Requirement::Artifact` sees the same definitions here as in a run. The
//! catalog is host-independent data, not evidence: with no filesystem it resolves nothing.

use std::sync::Arc;

use forensic_rs::prelude::testing::{InMemoryVirtualFileSystem, TestingRegistry};
use forensic_rs::prelude::*;
use frnsc_ntfs::fixtures::indx::{index_entry, indx_record};
use frnsc_ntfs::fixtures::sds::{sds_entry, security_descriptor};
use frnsc_ntfs::fixtures::usn::usn_v2;
use frnsc_ntfs::fixtures::volume::{VolumeBuilder, ROOT};
use frnsc_ntfs::fixtures::{
    file_name_value_times, times, MftBuilder, RecordBuilder, DAY, FILE_TIME_2020 as T,
};
use frnsc_ntfs::secure::SDS_BLOCK;
use frnsc_ntfs::FileRef;
use frnsc_vsys::fixtures::{gpt_disk, GptPart, BASIC_DATA};

use crate::catalog::Catalog;
use crate::evidence;

/// One named input.
pub struct Corpus {
    pub name: String,
    /// `garbage` corpora must not panic; every other check needs records to compare.
    pub kind: CorpusKind,
    pub sources: TriageSources,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CorpusKind {
    /// No filesystem, no registry: only the artifact catalog.
    Empty,
    /// Hostile bytes where parsers look for their artifacts.
    Garbage,
    /// Well-formed synthetic evidence.
    Valid,
    /// Evidence supplied on the command line.
    External,
}

/// Where artifacts live, relative to the system drive. Parsers disagree on whether a path
/// starts with `C:` (Amcache and the hive reader do, browser history does not), so garbage is
/// planted under both spellings.
const ARTIFACT_PATHS: &[&str] = &[
    "$MFT",
    "$Extend/$UsnJrnl:$J",
    "$Extend/$J",
    "$Secure:$SDS",
    "$I30",
    "Windows/AppCompat/Programs/Amcache.hve",
    "Windows/System32/Config/SYSTEM",
    "Windows/System32/Config/SOFTWARE",
    "Users/alice/NTUSER.DAT",
    "Users/alice/AppData/Local/Google/Chrome/User Data/Default/History",
    "Users/alice/AppData/Local/Microsoft/Edge/User Data/Default/History",
    "Windows/Prefetch/CMD.EXE-12345678.pf",
    "Windows/System32/winevt/Logs/Security.evtx",
    "Windows/System32/sru/SRUDB.dat",
    "Users/alice/AppData/Roaming/Microsoft/Windows/Recent/notes.lnk",
    "Users/alice/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/5f7b5f1e01b83767.automaticDestinations-ms",
    "Users/alice/AppData/Roaming/Microsoft/Windows/Recent/CustomDestinations/5f7b5f1e01b83767.customDestinations-ms",
    "$Recycle.Bin/S-1-5-21-1000-1000-1000-1001/$IAAAAAA.txt",
    "Recycler/S-1-5-21-1000-1000-1000-1001/INFO2",
    "Users/alice/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
    "Windows/System32/Tasks/Updater",
];

/// File signatures, so a parser gets past its magic check and into the body.
const MAGICS: &[&[u8]] = &[
    b"FILE0",
    b"regf",
    b"SQLite format 3\0",
    b"ElfFile\0",
    b"MAM\x04",
    b"SCCA",
    b"INDX",
];

/// Bytes to plant at the n-th artifact path.
type Filler = Box<dyn Fn(usize) -> Vec<u8>>;

pub const FEATURE_USAGE_SID: &str = "S-1-5-21-1000-1000-1000-1001";

/// Every built-in corpus.
pub fn standard(catalog: &Catalog) -> Vec<Corpus> {
    let mut out = vec![Corpus {
        name: "empty".into(),
        kind: CorpusKind::Empty,
        sources: TriageSources::builder()
            .catalog(frnsc_artifacts::catalog())
            .build(),
    }];
    let noise = noise(64 * 1024);
    let garbage: [(&str, Filler); 4] = [
        ("garbage-zeros", Box::new(|n| vec![0u8; n])),
        ("garbage-ones", Box::new(|n| vec![0xFFu8; n])),
        (
            "garbage-noise",
            Box::new(move |n| noise[..n.min(noise.len())].to_vec()),
        ),
        ("garbage-truncated", Box::new(|_| Vec::new())),
    ];
    for (name, bytes) in garbage {
        out.push(garbage_corpus(name, |i| bytes(4096 + i * 512)));
    }
    let noise = noise_seeded(64 * 1024, 0xF0E1_D2C3);
    out.push(garbage_corpus("garbage-magic", |i| {
        let mut b = MAGICS[i % MAGICS.len()].to_vec();
        b.extend_from_slice(&noise[..8192]);
        b
    }));
    out.push(Corpus {
        name: "valid-loose-ntfs".into(),
        kind: CorpusKind::Valid,
        sources: TriageSources::builder()
            .vfs(Arc::new(loose_ntfs()))
            .registry(Arc::new(feature_usage_registry()))
            .acquisition(Acquisition::RemoteCollection)
            .catalog(frnsc_artifacts::catalog())
            .build(),
    });
    out.push(Corpus {
        name: "valid-winevt-srum".into(),
        kind: CorpusKind::Valid,
        sources: TriageSources::builder()
            .vfs(Arc::new(winevt_srum_vfs()))
            .acquisition(Acquisition::ImageRead)
            .catalog(frnsc_artifacts::catalog())
            .build(),
    });
    out.push(Corpus {
        name: "valid-shell".into(),
        kind: CorpusKind::Valid,
        sources: TriageSources::builder()
            .vfs(Arc::new(shell_vfs()))
            .acquisition(Acquisition::RemoteCollection)
            .catalog(frnsc_artifacts::catalog())
            .build(),
    });
    out.push(Corpus {
        name: "valid-winfiles".into(),
        kind: CorpusKind::Valid,
        sources: TriageSources::builder()
            .vfs(Arc::new(winfiles_vfs()))
            .acquisition(Acquisition::RemoteCollection)
            .catalog(frnsc_artifacts::catalog())
            .build(),
    });
    out.extend(disk_corpus(catalog));
    out
}

fn garbage_corpus(name: &str, bytes: impl Fn(usize) -> Vec<u8>) -> Corpus {
    let mut fs = InMemoryVirtualFileSystem::new();
    for (i, p) in ARTIFACT_PATHS.iter().enumerate() {
        fs = fs
            .with_file(*p, bytes(i))
            .with_file(format!("C:/{p}"), bytes(i));
    }
    Corpus {
        name: name.into(),
        kind: CorpusKind::Garbage,
        sources: TriageSources::builder()
            .vfs(Arc::new(fs))
            .registry(Arc::new(garbage_registry()))
            .acquisition(Acquisition::ImageRead)
            .catalog(frnsc_artifacts::catalog())
            .build(),
    }
}

/// FeatureUsage values of the wrong type and with hostile names.
fn garbage_registry() -> TestingRegistry {
    let mut reg = TestingRegistry::empty();
    let base = format!(
        r"HKU\{FEATURE_USAGE_SID}\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage"
    );
    reg.add_value(
        &format!(r"{base}\AppSwitched"),
        "\u{0}\u{FFFD}",
        RegValue::new_sz("not a counter"),
    );
    reg.add_value(
        &format!(r"{base}\AppLaunch"),
        "",
        RegValue::Binary(vec![0xFF; 3]),
    );
    reg.add_value(
        &format!(r"{base}\ShowJumpView"),
        &"A".repeat(4096),
        RegValue::from_u32(u32::MAX),
    );
    reg
}

/// A small, well-formed FeatureUsage key for one user.
pub fn feature_usage_registry() -> TestingRegistry {
    let mut reg = TestingRegistry::empty();
    let base = format!(
        r"HKU\{FEATURE_USAGE_SID}\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage"
    );
    reg.add_value(
        &format!(r"{base}\AppSwitched"),
        "Microsoft.Windows.Explorer",
        RegValue::from_u32(5),
    );
    reg.add_value(
        &format!(r"{base}\AppLaunch"),
        "Microsoft.Windows.Explorer",
        RegValue::from_u32(2),
    );
    reg.add_value(
        &format!(r"{base}\TrayButtonClicked"),
        "Clock",
        RegValue::from_u32(11),
    );
    reg
}

/// Loose NTFS metadata files, as a triage tool exports them: `$MFT`, `$J`, a `$I30` and `$SDS`,
/// plus two prefetch files.
pub fn loose_ntfs() -> InMemoryVirtualFileSystem {
    InMemoryVirtualFileSystem::new()
        .with_file("C/$MFT", loose_mft())
        .with_file("C/$Extend/$UsnJrnl%3A$J", usn_journal())
        .with_file("C/Temp/$I30", i30())
        .with_file("C/$Secure%3A$SDS", sds())
        .with_file(
            "C/Windows/Prefetch/MIMI.EXE-0A1B2C3D.pf",
            prefetch_v17("MIMI.EXE", 0x0A1B_2C3D, T, 3),
        )
        .with_file(
            "C/Windows/Prefetch/CMD.EXE-4A81B364.pf",
            prefetch_v17("CMD.EXE", 0x4A81_B364, T + 3_600 * 10_000_000, 12),
        )
}

/// A well-formed `Security.evtx`/`System.evtx` and `SRUDB.dat`, at the exact paths the
/// `WindowsXMLEventLog*` and `WindowsSystemResourceUsageMonitorDatabaseFile` catalog definitions
/// name (see [`ARTIFACT_PATHS`]). Two event logs, not one, so `windows.evtx` has at least two
/// records: the readiness benchmark's `cancellation` check needs that to run rather than skip.
fn winevt_srum_vfs() -> InMemoryVirtualFileSystem {
    InMemoryVirtualFileSystem::new()
        .with_file(
            "Windows/System32/winevt/Logs/Security.evtx",
            frnsc_winevt::fixtures::evtx_file("Security"),
        )
        .with_file(
            "Windows/System32/winevt/Logs/System.evtx",
            frnsc_winevt::fixtures::evtx_file("System"),
        )
        .with_file(
            "Windows/System32/sru/SRUDB.dat",
            frnsc_esedb::fixtures::srum::srum_database()
                .expect("the synthetic SRUM database fixture is well-formed by construction"),
        )
}

/// Two shortcuts and a custom destinations Jump List with two tasks, in a user's Recent folder:
/// two records each for `windows.lnk` and `windows.jumplists`, so their `cancellation` check runs.
fn shell_vfs() -> InMemoryVirtualFileSystem {
    const RECENT: &str = "Users/alice/AppData/Roaming/Microsoft/Windows/Recent";
    let (notes, tool) = (shell_link("notes.txt"), shell_link("mimi.exe"));
    InMemoryVirtualFileSystem::new()
        .with_file(format!("{RECENT}/notes.lnk"), notes.clone())
        .with_file(format!("{RECENT}/mimi.lnk"), tool.clone())
        .with_file(
            format!("{RECENT}/CustomDestinations/5f7b5f1e01b83767.customDestinations-ms"),
            custom_destinations(&[notes, tool]),
        )
}

/// A Windows 10 Recycle Bin `$I` file: `original` deleted at a fixed time.
pub fn recycle_i(original: &str) -> Vec<u8> {
    let path: Vec<u8> = original
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut b = Vec::new();
    for field in [2u64, 42, T] {
        b.extend_from_slice(&field.to_le_bytes());
    }
    b.extend_from_slice(&((path.len() / 2) as u32).to_le_bytes());
    b.extend_from_slice(&path);
    b
}

/// A task file as `System32\Tasks` holds it: UTF-16 with its BOM.
pub fn scheduled_task(uri: &str, command: &str) -> Vec<u8> {
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\
         <Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\
         <RegistrationInfo><Date>2020-01-01T00:00:00</Date><URI>{uri}</URI></RegistrationInfo>\
         <Actions Context=\"Author\"><Exec><Command>{command}</Command></Exec></Actions></Task>"
    );
    std::iter::once(0xFEFF)
        .chain(xml.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// A deleted file, console history and two tasks: the `frnsc-winfiles` parsers' inputs.
fn winfiles_vfs() -> InMemoryVirtualFileSystem {
    const BIN: &str = "$Recycle.Bin/S-1-5-21-1000-1000-1000-1001";
    InMemoryVirtualFileSystem::new()
        .with_file(format!("{BIN}/$IAAAAAA.txt"), recycle_i(r"C:\notes.txt"))
        .with_file(format!("{BIN}/$IBBBBBB.exe"), recycle_i(r"C:\mimi.exe"))
        .with_file(
            "Users/alice/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
            b"whoami\r\nGet-Process\r\n".to_vec(),
        )
        .with_file(
            "Windows/System32/Tasks/Updater",
            scheduled_task(r"\Updater", r"C:\tool.exe"),
        )
        .with_file(
            "Windows/System32/Tasks/Backup",
            scheduled_task(r"\Backup", r"C:\backup.exe"),
        )
}

/// The class GUID of a shell link, as stored.
const LINK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

/// A minimal [MS-SHLLINK] file: the header with its three times, a relative path and the
/// terminal block.
pub fn shell_link(relative_path: &str) -> Vec<u8> {
    const HAS_RELATIVE_PATH: u32 = 0x08;
    const IS_UNICODE: u32 = 0x80;
    let mut b = vec![0u8; 0x4C];
    b[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
    b[4..20].copy_from_slice(&LINK_CLSID);
    b[20..24].copy_from_slice(&(HAS_RELATIVE_PATH | IS_UNICODE).to_le_bytes());
    // Creation, access and write times of the target.
    for at in [28, 36, 44] {
        b[at..at + 8].copy_from_slice(&T.to_le_bytes());
    }
    let units: Vec<u16> = relative_path.encode_utf16().collect();
    b.extend((units.len() as u16).to_le_bytes());
    b.extend(units.iter().flat_map(|u| u.to_le_bytes()));
    b.extend(0u32.to_le_bytes());
    b
}

/// A `*.customDestinations-ms` file with one tasks category holding `links`.
pub fn custom_destinations(links: &[Vec<u8>]) -> Vec<u8> {
    const VERSION: u32 = 2;
    const TASKS: u32 = 2;
    const FOOTER: u32 = 0xBABF_FBAB;
    // Header (version, category count, zero), then the category type and its entry count.
    let mut b = [VERSION, 1, 0, TASKS, links.len() as u32]
        .map(u32::to_le_bytes)
        .concat();
    for link in links {
        b.extend(LINK_CLSID);
        b.extend(link);
    }
    b.extend(FOOTER.to_le_bytes());
    b
}

/// A minimal Windows XP (v17) prefetch file: header, executable name and hash, one run time and
/// the run count, with no metrics, trace chains or volumes.
pub fn prefetch_v17(name: &str, hash: u32, last_run: u64, run_count: u32) -> Vec<u8> {
    let mut b = vec![0u8; 84 + 68];
    let len = b.len() as u32;
    b[0..4].copy_from_slice(&17u32.to_le_bytes());
    b[4..8].copy_from_slice(b"SCCA");
    b[12..16].copy_from_slice(&len.to_le_bytes());
    for (i, u) in name.encode_utf16().take(29).enumerate() {
        b[16 + 2 * i..18 + 2 * i].copy_from_slice(&u.to_le_bytes());
    }
    b[76..80].copy_from_slice(&hash.to_le_bytes());
    // File information, right after the 84-byte header.
    b[84 + 36..84 + 44].copy_from_slice(&last_run.to_le_bytes());
    b[84 + 60..84 + 64].copy_from_slice(&run_count.to_le_bytes());
    b
}

const TEMP: FileRef = FileRef::new(40, 1);

/// A loose `$MFT`: a directory, an allocated file, deleted files and one unreadable record.
pub fn loose_mft() -> Vec<u8> {
    let mut b = MftBuilder::new();
    b.put(
        40,
        RecordBuilder::file(40, 1)
            .directory()
            .std_info(T)
            .file_name(5, 5, "Temp", T)
            .build(),
    );
    b.put(
        41,
        RecordBuilder::file(41, 1)
            .std_info(T)
            .file_name(40, 1, "report.pdf", T)
            .resident_data("", b"%PDF")
            .build(),
    );
    b.put(
        42,
        RecordBuilder::file(42, 2)
            .deleted()
            .std_info(T + DAY)
            .file_name(40, 1, "mimi.exe", T)
            .resident_data("", b"MZ")
            .build(),
    );
    b.put(43, vec![0x5A; 1024]);
    b.build()
}

/// Two journal entries for a script in `Temp`, preceded by a sparse (zeroed) region.
fn usn_journal() -> Vec<u8> {
    let mut j = vec![0u8; 8192];
    j.extend(usn_v2(FileRef::new(60, 1), TEMP, 0x2000, T, 0x100, "x.ps1"));
    j.extend(usn_v2(
        FileRef::new(60, 1),
        TEMP,
        0x2050,
        T + 10,
        0x8000_0200,
        "x.ps1",
    ));
    j
}

/// One index node of `Temp`: a live entry, and a deleted one left in slack.
fn i30() -> Vec<u8> {
    let key = |name: &str| file_name_value_times(TEMP, name, &times(T), 1, 4096, 10);
    let live = vec![
        index_entry(FileRef::new(41, 1), &key("report.pdf")),
        index_entry(FileRef::new(44, 1), &key("notes.txt")),
    ];
    let slack = index_entry(FileRef::new(42, 1), &key("mimi.exe"));
    indx_record(0, &live, &slack, 4096)
}

/// Two security descriptors, mirrored in the second block as NTFS does.
fn sds() -> Vec<u8> {
    let mut stream = vec![0u8; 2 * SDS_BLOCK as usize];
    let e1 = sds_entry(256, 0, &security_descriptor("S-1-5-21-1000-1000-1000-1001"));
    let e2 = sds_entry(257, 0x90, &security_descriptor("S-1-5-18"));
    stream[..e1.len()].copy_from_slice(&e1);
    stream[0x90..0x90 + e2.len()].copy_from_slice(&e2);
    let (a, b) = stream.split_at_mut(SDS_BLOCK as usize);
    b[..0x90 + e2.len()].copy_from_slice(&a[..0x90 + e2.len()]);
    stream
}

/// A GPT disk with one NTFS partition, opened through the same code path as a real image.
fn disk_corpus(catalog: &Catalog) -> Vec<Corpus> {
    let base: Arc<dyn FileSystem> =
        Arc::new(InMemoryVirtualFileSystem::new().with_file("disk.raw", disk_image()));
    let ev = evidence::open_image_on(&base, "disk.raw", catalog, Acquisition::ImageRead);
    ev.sources
        .into_iter()
        .map(|s| {
            let mut b = TriageSources::builder()
                .vfs(s.vfs)
                .acquisition(s.acquisition)
                .registry(Arc::new(feature_usage_registry()))
                .catalog(frnsc_artifacts::catalog());
            if let Some(r) = s.registry {
                b = b.registry(r);
            }
            Corpus {
                name: format!("valid-{}", s.label),
                kind: CorpusKind::Valid,
                sources: b.build(),
            }
        })
        .collect()
}

/// `disk.raw`: GPT, one partition, NTFS holding a small Windows-like tree and a deleted tool.
pub fn disk_image() -> Vec<u8> {
    let mut b = VolumeBuilder::new(false);
    let windows = b.dir(ROOT, "Windows");
    let system32 = b.dir(windows, "System32");
    b.file(system32, "notepad.exe", b"MZ notepad");
    let users = b.dir(ROOT, "Users");
    let alice = b.dir(users, "alice");
    let tool = b.file(alice, "mimi.exe", b"MZ tool");
    b.delete(tool);
    let ntfs = b.build();

    const FIRST_LBA: u64 = 2048;
    let sectors = ntfs.len() as u64 / 512;
    let mut disk = gpt_disk(
        512,
        FIRST_LBA + sectors + 64,
        &[GptPart {
            type_guid: BASIC_DATA,
            first_lba: FIRST_LBA,
            last_lba: FIRST_LBA + sectors - 1,
            name: "Windows",
        }],
    );
    let at = (FIRST_LBA * 512) as usize;
    disk[at..at + ntfs.len()].copy_from_slice(&ntfs);
    disk
}

fn noise(n: usize) -> Vec<u8> {
    noise_seeded(n, 0x9E37_79B9_7F4A_7C15)
}

/// Deterministic pseudo-random bytes (xorshift64), so every benchmark run sees the same input.
fn noise_seeded(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

#[cfg(test)]
mod prefetch_fixture_tests {
    use forensic_rs::prelude::FileSystem;

    #[test]
    fn the_synthetic_prefetch_file_parses_cleanly() {
        let bytes = super::prefetch_v17("MIMI.EXE", 0x0A1B_2C3D, super::T, 3);
        let file = forensic_rs::prelude::testing::InMemoryVirtualFileSystem::new()
            .with_file("x.pf", bytes)
            .open(forensic_rs::prelude::FPath::new("x.pf"))
            .unwrap();
        let pf =
            frnsc_prefetch::prefetch::read_prefetch_file("MIMI.EXE-0A1B2C3D.pf", file).unwrap();
        assert_eq!(pf.name, "MIMI.EXE");
        assert_eq!(pf.run_count, 3);
        assert_eq!(pf.last_run_times[0].to_win_filetime().unwrap(), super::T);
        assert!(pf.anomalies.is_empty(), "{:?}", pf.anomalies);
    }
}
