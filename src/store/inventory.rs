//! [`FileInventory`]: a source's forensic-rs inventory as a JSONL file, written entry by entry
//! and read back the same way (forensic-rs ADR-0008).
//!
//! One line per entry, in walk order. It is part of the run's output (`inventory.jsonl` next
//! to the timeline) and of the manifest, and the parsers locate their artifacts against it
//! instead of each walking the source.

use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use forensic_rs::inventory::{Inventory, InventoryEntry, InventoryWriter};
use forensic_rs::prelude::*;

/// Writes an inventory as JSONL.
pub struct JsonlInventoryWriter {
    out: BufWriter<File>,
    path: PathBuf,
    count: u64,
}

impl JsonlInventoryWriter {
    /// Creates (truncating) `path`.
    pub fn create(path: &Path) -> ForensicResult<Self> {
        Ok(Self {
            out: BufWriter::new(File::create(path)?),
            path: path.to_path_buf(),
            count: 0,
        })
    }

    /// The inventory just written, for reading back. Call after the build finished.
    pub fn into_inventory(self) -> FileInventory {
        FileInventory {
            path: self.path,
            len: self.count,
        }
    }
}

impl InventoryWriter for JsonlInventoryWriter {
    fn write(&mut self, entry: &InventoryEntry) -> ForensicResult<()> {
        serde_json::to_writer(&mut self.out, entry)
            .map_err(|e| ForensicError::other("inventory", e.to_string()))?;
        self.out.write_all(b"\n")?;
        self.count += 1;
        Ok(())
    }

    fn finish(&mut self) -> ForensicResult<()> {
        self.out.flush()?;
        Ok(())
    }
}

/// An inventory in a JSONL file, read sequentially on every pass: nothing of it stays
/// resident between passes.
pub struct FileInventory {
    path: PathBuf,
    len: u64,
}

impl FileInventory {
    /// An inventory file written earlier (by [`JsonlInventoryWriter`]), counted in one pass.
    pub fn open(path: &Path) -> ForensicResult<Self> {
        let mut len = 0;
        for line in BufReader::new(File::open(path)?).lines() {
            line?;
            len += 1;
        }
        Ok(Self {
            path: path.to_path_buf(),
            len,
        })
    }
}

impl Inventory for FileInventory {
    fn entries(&self) -> Box<dyn Iterator<Item = ForensicResult<InventoryEntry>> + '_> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(e) => return Box::new(std::iter::once(Err(e.into()))),
        };
        Box::new(BufReader::new(file).lines().map(|line| {
            let line = line?;
            serde_json::from_str(&line)
                .map_err(|e| ForensicError::other("inventory", e.to_string()))
        }))
    }

    fn len(&self) -> u64 {
        self.len
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use forensic_rs::inventory::{InventoryBuilder, MemoryInventory};
    use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;

    use super::*;

    #[test]
    fn reads_back_what_was_written() {
        let dir = std::env::temp_dir().join(format!("frnsc-inv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let vfs: Arc<dyn FileSystem> = Arc::new(
            InMemoryVirtualFileSystem::new()
                .with_file("Windows/System32/config/SAM", b"regf".to_vec())
                .with_file("Users/a b/ntuser.dat", b"regf".to_vec()),
        );
        let mut writer = JsonlInventoryWriter::create(&dir.join("inventory.jsonl")).unwrap();
        InventoryBuilder::new().build(&vfs, &mut writer).unwrap();
        let file = writer.into_inventory();
        let mut memory = MemoryInventory::new();
        InventoryBuilder::new().build(&vfs, &mut memory).unwrap();
        let read: Vec<InventoryEntry> = file.entries().map(Result::unwrap).collect();
        let expected: Vec<InventoryEntry> = memory.entries().map(Result::unwrap).collect();
        assert_eq!(read, expected);
        assert_eq!(file.len(), expected.len() as u64);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
