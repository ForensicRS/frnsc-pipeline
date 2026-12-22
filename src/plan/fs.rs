//! Filesystem views for plans: one that records what a backend opens, so a lock can name it,
//! and one that reads only what a lock names, so a locked run reads nothing else. With the
//! second goes the inventory a locked run offers its parsers ([`LockedFs::offer`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use forensic_rs::inventory::{EntryKind, Inventory, InventoryWriter, MemoryInventory};
use forensic_rs::prelude::*;
use forensic_rs::traits::vfs::VMetadata;
use serde::Serialize;

use super::path_key;

/// Passes every call through to `inner` and records each path opened successfully. A lock
/// builds a backend (the hive `Registry`) over it to learn which files that backend reads.
pub struct RecordingFs {
    inner: Arc<dyn FileSystem>,
    opened: Mutex<BTreeSet<String>>,
}

impl RecordingFs {
    pub fn new(inner: Arc<dyn FileSystem>) -> Self {
        Self {
            inner,
            opened: Mutex::new(BTreeSet::new()),
        }
    }

    /// Every path opened so far, as it was asked for, sorted.
    pub fn opened(&self) -> Vec<String> {
        self.opened
            .lock()
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default()
    }
}

impl FileSystem for RecordingFs {
    fn open(&self, path: &FPath) -> ForensicResult<Box<dyn VirtualFile>> {
        let file = self.inner.open(path)?;
        if let Ok(mut set) = self.opened.lock() {
            set.insert(path_key(path.as_str(), CaseSensitivity::Sensitive));
        }
        Ok(file)
    }

    fn metadata(&self, path: &FPath) -> ForensicResult<VMetadata> {
        self.inner.metadata(path)
    }

    fn read_link(&self, path: &FPath) -> ForensicResult<FPathBuf> {
        self.inner.read_link(path)
    }

    fn read_dir(
        &self,
        path: &FPath,
    ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<DirEntry>> + '_>> {
        self.inner.read_dir(path)
    }

    fn source(&self) -> SourceKind {
        self.inner.source()
    }

    fn case_sensitivity(&self) -> CaseSensitivity {
        self.inner.case_sensitivity()
    }
}

/// How many refused paths a [`LockedFs`] keeps by name; the rest are only counted.
pub const DENIED_SAMPLE: usize = 100;

/// The files of a source that its lock does not name, so a locked run did not offer them to its
/// parsers. Counted, not listed: the run's `inventory.jsonl` lists every file of the source.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct NotOffered {
    /// Every such file (or link), of any kind.
    pub files: u64,
    /// Those a format factory claims, by its name as `inventory.jsonl` gives it (`format`): the
    /// ones a parser is likely to read.
    pub by_format: BTreeMap<String, u64>,
}

/// A source as a locked run sees it: whole for listing, readable only where the lock says.
///
/// Listings, metadata and link targets pass through: which paths exist, their kinds, sizes and
/// where each link points are fixed by the source's inventory digest, which the run verified
/// against the lock. Content is not:
/// opening a file the lock does not name is refused as "not found", counted, and its path kept
/// (the first [`DENIED_SAMPLE`] in path order), so the run can say what its plan left out. A
/// missing path is plainly "not found", as on the source itself, and is not counted.
/// Alternate streams, unallocated space and deleted entries are content outside any lock, so
/// this view offers none of them.
pub struct LockedFs {
    inner: Arc<dyn FileSystem>,
    case: CaseSensitivity,
    files: BTreeSet<String>,
    denied: Mutex<(u64, BTreeSet<String>)>,
}

impl LockedFs {
    /// A view of `inner` that reads only `paths` (paths inside the source, as a lock names
    /// them).
    pub fn new<'p>(inner: Arc<dyn FileSystem>, paths: impl IntoIterator<Item = &'p str>) -> Self {
        let case = inner.case_sensitivity();
        let files = paths.into_iter().map(|p| path_key(p, case)).collect();
        Self {
            inner,
            case,
            files,
            denied: Mutex::new((0, BTreeSet::new())),
        }
    }

    /// Whether `path` is a locked file.
    pub fn is_locked(&self, path: &str) -> bool {
        self.files.contains(&path_key(path, self.case))
    }

    /// Whether an error about `path` can only be this view refusing it: a file the source has and
    /// the lock does not name.
    pub fn is_refused(&self, path: &FPath) -> bool {
        !self.is_locked(path.as_str()) && self.inner.metadata(path).is_ok_and(|meta| !meta.is_dir())
    }

    /// The entries of `all`, the source's inventory, that a locked run offers its parsers: the
    /// locked files, and `directories` (those a selector matched where it expects a file, which
    /// the lock names but does not hash). A parser that locates its files among them never tries
    /// one only to be refused. They are the union of every task's files (and the registry
    /// backend's), not one task's: a parser can be offered, and read, a file that only another
    /// task locked. What is left out is counted. Kept in memory: like the locked paths, it grows
    /// with the lock, not the evidence.
    pub fn offer(
        &self,
        all: &dyn Inventory,
        directories: &[String],
    ) -> ForensicResult<(MemoryInventory, NotOffered)> {
        let directories: BTreeSet<String> =
            directories.iter().map(|d| path_key(d, self.case)).collect();
        let mut offered = MemoryInventory::new();
        let mut left_out = NotOffered::default();
        for entry in all.entries() {
            let entry = entry?;
            let key = path_key(&entry.path, self.case);
            if self.files.contains(&key) || directories.contains(&key) {
                offered.write(&entry)?;
            } else if entry.kind != EntryKind::Directory {
                left_out.files += 1;
                if let Some(format) = entry.format {
                    *left_out.by_format.entry(format).or_default() += 1;
                }
            }
        }
        Ok((offered, left_out))
    }

    /// Refused opens: the total, and the first [`DENIED_SAMPLE`] paths in path order.
    pub fn denied(&self) -> (u64, Vec<String>) {
        self.denied
            .lock()
            .map(|d| (d.0, d.1.iter().cloned().collect()))
            .unwrap_or_default()
    }

    fn deny(&self, path: &FPath) {
        if let Ok(mut d) = self.denied.lock() {
            d.0 += 1;
            d.1.insert(path_key(path.as_str(), CaseSensitivity::Sensitive));
            if d.1.len() > DENIED_SAMPLE {
                let last = d.1.iter().next_back().cloned();
                if let Some(last) = last {
                    d.1.remove(&last);
                }
            }
        }
    }
}

impl FileSystem for LockedFs {
    fn open(&self, path: &FPath) -> ForensicResult<Box<dyn VirtualFile>> {
        if self.is_locked(path.as_str()) {
            return self.inner.open(path);
        }
        match self.inner.metadata(path) {
            // Opening a directory reads no content: the source's own answer stands.
            Ok(meta) if meta.is_dir() => self.inner.open(path),
            Ok(_) => {
                self.deny(path);
                Err(ForensicError::path_not_found(path))
            }
            Err(e) => Err(e),
        }
    }

    fn metadata(&self, path: &FPath) -> ForensicResult<VMetadata> {
        self.inner.metadata(path)
    }

    fn read_link(&self, path: &FPath) -> ForensicResult<FPathBuf> {
        self.inner.read_link(path)
    }

    fn read_dir(
        &self,
        path: &FPath,
    ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<DirEntry>> + '_>> {
        self.inner.read_dir(path)
    }

    fn source(&self) -> SourceKind {
        self.inner.source()
    }

    fn case_sensitivity(&self) -> CaseSensitivity {
        self.case
    }
}

#[cfg(test)]
mod tests {
    use forensic_rs::inventory::InventoryEntry;
    use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;

    use super::*;

    #[test]
    fn records_only_successful_opens() {
        let inner: Arc<dyn FileSystem> =
            Arc::new(InMemoryVirtualFileSystem::new().with_file("a/b.txt", b"x".to_vec()));
        let fs = RecordingFs::new(inner);
        assert!(fs.open(FPath::new("/a/b.txt")).is_ok());
        assert!(fs.open(FPath::new("a/missing")).is_err());
        assert!(fs.metadata(FPath::new("a")).is_ok());
        assert_eq!(fs.opened(), vec!["a/b.txt".to_string()]);
    }

    fn locked() -> LockedFs {
        let inner: Arc<dyn FileSystem> = Arc::new(
            InMemoryVirtualFileSystem::new()
                .with_file("Windows/System32/config/SYSTEM", b"regf".to_vec())
                .with_file("Windows/System32/config/SAM", b"regf".to_vec())
                .with_file("Windows/notes.txt", b"x".to_vec()),
        );
        LockedFs::new(inner, ["Windows/System32/config/SYSTEM"])
    }

    #[test]
    fn a_locked_run_is_offered_only_what_the_lock_names() {
        let fs = locked();
        let mut all = MemoryInventory::new();
        for (path, kind, format) in [
            ("Windows", EntryKind::Directory, None),
            ("Windows/System32/config", EntryKind::Directory, None),
            (
                "/Windows/System32/config/SYSTEM",
                EntryKind::File,
                Some("hive"),
            ),
            ("Windows/System32/config/SAM", EntryKind::File, Some("hive")),
            ("Windows/notes.txt", EntryKind::File, None),
            ("Windows/link", EntryKind::Symlink, None),
        ] {
            all.write(&InventoryEntry {
                path: path.to_string(),
                kind,
                size: None,
                attributes: 0,
                format: format.map(str::to_string),
                format_score: None,
                link_target: None,
            })
            .unwrap();
        }
        let (offered, left_out) = fs
            .offer(&all, &["Windows/System32/config".to_string()])
            .unwrap();
        let paths: Vec<String> = offered.entries().map(|e| e.unwrap().path).collect();
        assert_eq!(
            paths,
            ["Windows/System32/config", "/Windows/System32/config/SYSTEM"]
        );
        assert_eq!(left_out.files, 3);
        assert_eq!(left_out.by_format, BTreeMap::from([("hive".into(), 1)]));
    }

    #[test]
    fn a_locked_view_reads_only_the_locked_files() {
        let fs = locked();
        assert!(fs
            .open(FPath::new("Windows/System32/config/SYSTEM"))
            .is_ok());
        assert!(fs
            .open(FPath::new("/Windows/System32/config/SYSTEM"))
            .is_ok());

        // Listing and metadata are whole: the inventory digest already fixes them.
        assert!(fs.metadata(FPath::new("Windows/notes.txt")).is_ok());
        let listed = fs
            .read_dir(FPath::new("Windows/System32/config"))
            .unwrap()
            .count();
        assert_eq!(listed, 2);

        // Content outside the lock is refused as "not found" and counted.
        let sam = fs.open(FPath::new("Windows/System32/config/SAM"));
        assert!(sam.is_err_and(|e| e.is_not_found()));
        assert!(fs.open(FPath::new("Windows/notes.txt")).is_err());
        // A path that does not exist is just missing, as on the source.
        assert!(fs.open(FPath::new("Windows/missing")).is_err());

        assert_eq!(
            fs.denied(),
            (
                2,
                vec![
                    "Windows/System32/config/SAM".to_string(),
                    "Windows/notes.txt".to_string()
                ]
            )
        );
    }
}
