//! [`FileProvenanceBackend`]: a run's provenance sources and records on disk (ADR-0008).
//!
//! Sources and records are JSON entries in two [`VarLog`]s in the run's work directory, read
//! back through the shared [`BlockCache`]. JSON (not a hand-packed layout) keeps the files
//! readable and survives new `Acquisition`/`Recovery` variants. The store's dedup lookups
//! stay in memory: about a dozen bytes per distinct source, not the source key itself.

use std::path::Path;
use std::sync::{Arc, Mutex};

use forensic_rs::core::cache::BlockCache;
use forensic_rs::prelude::*;
use forensic_rs::provenance::{ProvenanceBackend, SourceKey, StoredRecord};

use super::log::VarLog;

/// Sources and records in `<dir>/provenance-sources.*` and `<dir>/provenance-records.*`.
pub struct FileProvenanceBackend {
    sources: VarLog,
    records: VarLog,
    /// The first storage error; once set, appends still return a dense index (the store
    /// needs one) but nothing more is trusted.
    error: Mutex<Option<String>>,
}

impl std::fmt::Debug for FileProvenanceBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileProvenanceBackend")
            .field("sources", &self.sources.len())
            .field("records", &self.records.len())
            .finish()
    }
}

impl FileProvenanceBackend {
    /// Creates the backend's files in `dir`, which must exist.
    pub fn create(dir: &Path, cache: &Arc<BlockCache>) -> ForensicResult<Self> {
        Ok(Self {
            sources: VarLog::create(dir, "provenance-sources", cache)?,
            records: VarLog::create(dir, "provenance-records", cache)?,
            error: Mutex::new(None),
        })
    }

    fn fail(&self, what: &str, e: impl std::fmt::Display) {
        let mut error = self.error.lock().unwrap_or_else(|p| p.into_inner());
        if error.is_none() {
            *error = Some(format!("provenance {what}: {e}"));
        }
    }

    fn append(&mut self, which: Which, bytes: serde_json::Result<Vec<u8>>) -> u32 {
        let log = match which {
            Which::Sources => &mut self.sources,
            Which::Records => &mut self.records,
        };
        let fallback = log.len();
        let result = bytes
            .map_err(|e| e.to_string())
            .and_then(|b| log.push(&b).map_err(|e| e.to_string()));
        match result {
            Ok(index) => index,
            Err(e) => {
                self.fail(which.name(), e);
                fallback
            }
        }
    }

    fn read<T: serde::de::DeserializeOwned>(&self, which: Which, index: u32) -> Option<T> {
        let log = match which {
            Which::Sources => &self.sources,
            Which::Records => &self.records,
        };
        match log.get(index) {
            Ok(Some(bytes)) => match serde_json::from_slice(&bytes) {
                Ok(value) => Some(value),
                Err(e) => {
                    self.fail(which.name(), e);
                    None
                }
            },
            Ok(None) => None,
            Err(e) => {
                self.fail(which.name(), e);
                None
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Which {
    Sources,
    Records,
}

impl Which {
    fn name(self) -> &'static str {
        match self {
            Which::Sources => "sources",
            Which::Records => "records",
        }
    }
}

impl ProvenanceBackend for FileProvenanceBackend {
    fn append_source(&mut self, key: SourceKey) -> u32 {
        let bytes = serde_json::to_vec(&key);
        self.append(Which::Sources, bytes)
    }

    fn source(&self, index: u32) -> Option<SourceKey> {
        self.read(Which::Sources, index)
    }

    fn source_count(&self) -> u32 {
        self.sources.len()
    }

    fn append_record(&mut self, record: StoredRecord) -> u32 {
        let bytes = serde_json::to_vec(&record);
        self.append(Which::Records, bytes)
    }

    fn record(&self, index: u32) -> Option<StoredRecord> {
        self.read(Which::Records, index)
    }

    fn record_count(&self) -> u32 {
        self.records.len()
    }

    fn health(&self) -> ForensicResult<()> {
        match self
            .error
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            None => Ok(()),
            Some(e) => Err(ForensicError::other("provenance", e.clone())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use forensic_rs::provenance::ProvenanceStore;

    #[test]
    fn the_side_table_is_the_same_bytes_as_the_memory_backend() {
        let dir = std::env::temp_dir().join(format!("frnsc-prov-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cache = BlockCache::new(1 << 20, 4096);
        let file = ProvenanceStore::with_backend(Box::new(
            FileProvenanceBackend::create(&dir, &cache).unwrap(),
        ));
        let memory = ProvenanceStore::new();
        for store in [&file, &memory] {
            for i in 0..20_000u32 {
                let source = store.register_source(SourceKey::Path(format!("C/f{}", i % 5_000)));
                let id = source.mint(Acquisition::ImageRead, Recovery::Allocated);
                if i % 1_000 == 0 {
                    store.derive(id, Recovery::Carved);
                }
            }
        }
        assert_eq!(file.source_count(), 5_000);
        assert_eq!(file.record_count(), memory.record_count());
        let (mut a, mut b) = (Vec::new(), Vec::new());
        file.write_side_table(&mut a, "t", 1).unwrap();
        memory.write_side_table(&mut b, "t", 1).unwrap();
        assert_eq!(a, b);
        assert!(file.health().is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
