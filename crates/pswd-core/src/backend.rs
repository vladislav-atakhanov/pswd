use std::{
    fs::File,
    io::{Cursor, Read, Result, Seek, Write},
};

/// Abstraction over the byte container backing a [`Storage`](crate::Storage).
///
/// Implementors provide the usual `Read`/`Write`/`Seek` operations plus two
/// durability/length helpers so the core crate does not need to depend on the
/// filesystem directly.
pub trait StorageBackend: Read + Write + Seek {
    /// Flushes pending writes so they survive a crash/power loss.
    fn sync(&mut self) -> Result<()>;

    /// Returns the current length of the underlying container in bytes.
    fn len(&self) -> Result<u64>;

    /// Returns whether the underlying container is empty.
    fn is_empty(&self) -> Result<bool> {
        self.len().map(|len| len == 0)
    }
}

impl StorageBackend for File {
    fn sync(&mut self) -> Result<()> {
        self.sync_all()
    }

    fn len(&self) -> Result<u64> {
        Ok(self.metadata()?.len())
    }
}

impl StorageBackend for Cursor<Vec<u8>> {
    fn sync(&mut self) -> Result<()> {
        // In-memory buffers need no durability work.
        Ok(())
    }

    fn len(&self) -> Result<u64> {
        Ok(self.get_ref().len() as u64)
    }
}
