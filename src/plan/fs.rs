//! Filesystem views for plans: one that records what a backend opens, so a lock can name it.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use forensic_rs::prelude::*;
use forensic_rs::traits::vfs::VMetadata;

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

#[cfg(test)]
mod tests {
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
}
