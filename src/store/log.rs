//! Append-only files in the run's work directory, read back through forensic-rs's bounded
//! [`BlockCache`] (ADR-0008).
//!
//! [`AppendFile`] holds at most [`FLUSH_AT`] unwritten bytes in memory; everything else is on
//! disk and is read through the cache, so resident memory does not grow with what was
//! appended. [`VarLog`] stores variable-length entries addressed by a dense index, with a
//! fixed-width offset file beside the data.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use forensic_rs::core::cache::BlockCache;

/// Unwritten bytes an [`AppendFile`] keeps before writing them out.
pub const FLUSH_AT: usize = 256 << 10;

#[cfg(unix)]
fn read_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(file, buf, offset)
}

#[cfg(windows)]
fn read_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(file, buf, offset)
}

#[cfg(unix)]
fn write_all_at(file: &File, offset: u64, buf: &[u8]) -> io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(file, buf, offset)
}

#[cfg(windows)]
fn write_all_at(file: &File, mut offset: u64, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = std::os::windows::fs::FileExt::seek_write(file, buf, offset)?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        offset += n as u64;
        buf = &buf[n..];
    }
    Ok(())
}

/// A file that only grows: appends go to a small in-memory tail, written out every
/// [`FLUSH_AT`] bytes; reads see both.
pub struct AppendFile {
    file: File,
    /// Bytes written to `file`.
    on_disk: AtomicU64,
    cache: Arc<BlockCache>,
    file_id: u64,
    pending: Vec<u8>,
}

impl AppendFile {
    /// Creates (truncating) `path`.
    pub fn create(path: &Path, cache: Arc<BlockCache>) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        let file_id = cache.register_file();
        Ok(Self {
            file,
            on_disk: AtomicU64::new(0),
            cache,
            file_id,
            pending: Vec::new(),
        })
    }

    /// Total length, written and pending.
    pub fn len(&self) -> u64 {
        self.on_disk.load(Ordering::Acquire) + self.pending.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Appends `bytes`, returning the offset they start at.
    pub fn append(&mut self, bytes: &[u8]) -> io::Result<u64> {
        let at = self.len();
        self.pending.extend_from_slice(bytes);
        if self.pending.len() >= FLUSH_AT {
            self.flush()?;
        }
        Ok(at)
    }

    /// Writes the pending tail out.
    pub fn flush(&mut self) -> io::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let end = self.on_disk.load(Ordering::Acquire);
        write_all_at(&self.file, end, &self.pending)?;
        self.on_disk
            .store(end + self.pending.len() as u64, Ordering::Release);
        self.pending.clear();
        // The block that held the old end was cached short; it now has more bytes.
        self.cache
            .invalidate(self.file_id, end / self.cache.block_size() as u64);
        Ok(())
    }

    /// Fills `buf` from `offset`, from disk (through the cache) and the pending tail.
    pub fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let on_disk = self.on_disk.load(Ordering::Acquire);
        let end = offset
            .checked_add(buf.len() as u64)
            .filter(|end| *end <= self.len())
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        let split = on_disk.clamp(offset, end);
        let (disk_part, tail_part) = buf.split_at_mut((split - offset) as usize);
        if !disk_part.is_empty() {
            self.read_disk(offset, disk_part)?;
        }
        if !tail_part.is_empty() {
            let from = (split - on_disk) as usize;
            tail_part.copy_from_slice(&self.pending[from..from + tail_part.len()]);
        }
        Ok(())
    }
}

impl AppendFile {
    /// Fills `buf` from the written part, block by block through the shared cache.
    fn read_disk(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let block_size = self.cache.block_size() as u64;
        let on_disk = self.on_disk.load(Ordering::Acquire);
        let mut copied = 0usize;
        while copied < buf.len() {
            let at = offset + copied as u64;
            let block = at / block_size;
            let data = self.cache.get_or_load(self.file_id, block, || {
                let start = block * block_size;
                let len = on_disk.saturating_sub(start).min(block_size) as usize;
                let mut data = vec![0u8; len];
                let mut filled = 0;
                while filled < len {
                    match read_at(&self.file, start + filled as u64, &mut data[filled..]) {
                        Ok(0) => break,
                        Ok(n) => filled += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => return Err(e),
                    }
                }
                data.truncate(filled);
                Ok(data)
            })?;
            let within = (at - block * block_size) as usize;
            if within >= data.len() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let n = (data.len() - within).min(buf.len() - copied);
            buf[copied..copied + n].copy_from_slice(&data[within..within + n]);
            copied += n;
        }
        Ok(())
    }
}

/// Variable-length entries by dense index: the bytes in one [`AppendFile`], each entry's end
/// offset (u64 little-endian) in another.
pub struct VarLog {
    data: AppendFile,
    ends: AppendFile,
    count: u32,
}

impl VarLog {
    /// Creates `<dir>/<name>.data` and `<dir>/<name>.ends`.
    pub fn create(dir: &Path, name: &str, cache: &Arc<BlockCache>) -> io::Result<Self> {
        Ok(Self {
            data: AppendFile::create(&dir.join(format!("{name}.data")), Arc::clone(cache))?,
            ends: AppendFile::create(&dir.join(format!("{name}.ends")), Arc::clone(cache))?,
            count: 0,
        })
    }

    pub fn len(&self) -> u32 {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Appends an entry, returning its index.
    pub fn push(&mut self, bytes: &[u8]) -> io::Result<u32> {
        let index = self.count;
        let next = index
            .checked_add(1)
            .ok_or_else(|| io::Error::other("log holds u32::MAX entries"))?;
        self.data.append(bytes)?;
        self.ends.append(&self.data.len().to_le_bytes())?;
        self.count = next;
        Ok(index)
    }

    /// The entry at `index`, or `None` past the end.
    pub fn get(&self, index: u32) -> io::Result<Option<Vec<u8>>> {
        if index >= self.count {
            return Ok(None);
        }
        let end = self.end_of(index)?;
        let start = match index {
            0 => 0,
            i => self.end_of(i - 1)?,
        };
        let len = usize::try_from(end.saturating_sub(start))
            .map_err(|_| io::Error::other("entry too large"))?;
        let mut buf = vec![0u8; len];
        self.data.read_exact_at(start, &mut buf)?;
        Ok(Some(buf))
    }

    fn end_of(&self, index: u32) -> io::Result<u64> {
        let mut raw = [0u8; 8];
        self.ends.read_exact_at(u64::from(index) * 8, &mut raw)?;
        Ok(u64::from_le_bytes(raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("frnsc-store-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn entries_read_back_before_and_after_flushing() {
        let dir = scratch("varlog");
        let cache = BlockCache::new(1 << 16, 4096);
        let mut log = VarLog::create(&dir, "t", &cache).unwrap();
        let entry = |i: u32| format!("entry-{i}-{}", "x".repeat((i % 97) as usize)).into_bytes();
        // Enough to flush several times, with reads interleaved with appends.
        for i in 0..50_000 {
            assert_eq!(log.push(&entry(i)).unwrap(), i);
            if i % 1_000 == 0 {
                assert_eq!(log.get(i / 2).unwrap().unwrap(), entry(i / 2));
            }
        }
        for i in (0..50_000).step_by(997) {
            assert_eq!(log.get(i).unwrap().unwrap(), entry(i));
        }
        assert_eq!(log.get(50_000).unwrap(), None);
        assert!(cache.resident_bytes() <= 1 << 16);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
