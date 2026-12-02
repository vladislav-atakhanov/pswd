use std::{
    io::{Error, ErrorKind, Read, Result, SeekFrom},
    time::Duration,
};

mod backend;
pub mod blob;
mod commit;
mod header;
mod page;
mod pass_name;
#[allow(dead_code)]
mod tree;

use crate::{commit::CommitRecord, header::Header};
pub use backend::{MemBackend, StorageBackend};
pub use commit::CommitSlot;
pub use page::{DATA_START, MAX_PLAINTEXT, PAGE_SIZE, PageKind, PageStore};
pub use pass_name::PassName;

use zeroize::Zeroizing;
pub type Password = Zeroizing<String>;

pub struct Storage<B: StorageBackend> {
    backend: B,
    header: Header,
    active_commit: CommitRecord,
    active_slot: CommitSlot,
}

impl<B: StorageBackend> Storage<B> {
    /// Initializes a new container on `backend`.
    ///
    /// The container format is written starting at offset 0. Any existing
    /// contents are overwritten in the written regions but the backend is not
    /// truncated, so callers that need a fresh container should provide an
    /// empty backend (for example a newly created file).
    pub fn init(mut backend: B, master_password: &str) -> Result<Self> {
        backend.seek(SeekFrom::Start(0))?;

        let header = Header::new()?;
        header.write_all(&mut backend, master_password)?;

        let first = CommitRecord::new(0, 0, header.vault_key.as_slice(), CommitSlot::A)?;
        let second = CommitRecord::new(0, 0, header.vault_key.as_slice(), CommitSlot::B)?;
        first.write_to(&mut backend, CommitSlot::A.offset())?;
        second.write_to(&mut backend, CommitSlot::B.offset())?;
        backend.sync()?;

        Ok(Self {
            backend,
            header,
            active_commit: first,
            active_slot: CommitSlot::A,
        })
    }

    pub fn open(mut backend: B, master_password: &str) -> Result<Self> {
        backend.seek(SeekFrom::Start(0))?;
        let header = Header::read_from(&mut backend, master_password)?;

        backend.seek(SeekFrom::Start(CommitSlot::A.offset()))?;
        let first =
            CommitRecord::read_from(&mut backend, header.vault_key.as_slice(), CommitSlot::A).ok();
        backend.seek(SeekFrom::Start(CommitSlot::B.offset()))?;
        let second =
            CommitRecord::read_from(&mut backend, header.vault_key.as_slice(), CommitSlot::B).ok();

        let (active_slot, active_commit) = [(CommitSlot::A, first), (CommitSlot::B, second)]
            .into_iter()
            .filter_map(|(slot, record)| record.map(|record| (slot, record)))
            .max_by_key(|(_, record)| record.generation())
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "No valid commit record"))?;

        Ok(Self {
            backend,
            header,
            active_commit,
            active_slot,
        })
    }

    pub fn commit_root(&mut self, new_root: u64) -> Result<()> {
        let generation = self
            .active_commit
            .generation()
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "generation overflow"))?;
        let slot = self.active_slot.other();
        let record =
            CommitRecord::new(new_root, generation, self.header.vault_key.as_slice(), slot)?;

        record.write_to(&mut self.backend, slot.offset())?;
        self.backend.sync()?;

        self.active_commit = record;
        self.active_slot = slot;
        Ok(())
    }

    pub fn root(&self) -> u64 {
        self.active_commit.root()
    }

    pub fn generation(&self) -> u64 {
        self.active_commit.generation()
    }

    pub fn page_store(&mut self) -> Result<(&mut B, PageStore)> {
        let page_store = PageStore::new(&mut self.backend, &self.header.vault_key)?;
        Ok((&mut self.backend, page_store))
    }

    pub fn into_inner(self) -> B {
        self.backend
    }
}

impl<B: StorageBackend> Storage<B> {
    pub fn exists(&self, name: &str) -> Result<bool> {
        println!("[exists] {}", name);
        Ok(true)
    }
    pub fn insert(
        &mut self,
        name: &str,
        reader: &mut impl Read,
        since_epoch: Duration,
    ) -> Result<()> {
        let modified_at = u32::try_from(since_epoch.as_secs() / 60)
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "timestamp overflow"))?;
        if self.exists(name)? {
            self.remove(name)?;
        }
        let content: Password = std::io::read_to_string(reader)?.into();
        println!("[insert] {} {:?} {:?}", name, content.as_str(), modified_at);
        Ok(())
    }
    pub fn min(&self) -> Result<(&PassName, Duration)> {
        self.search("")?
            .min_by_key(|(_, d)| *d)
            .ok_or(Error::new(ErrorKind::NotFound, "Storage is empty"))
    }
    pub fn search<'a>(
        &'a self,
        _query: &'a str,
    ) -> Result<impl Iterator<Item = (&'a PassName, Duration)>> {
        Ok(std::iter::empty())
    }
    pub fn read(&self, name: &str) -> Result<impl Read + use<B>> {
        if !self.exists(name)? {
            return Err(Error::new(ErrorKind::NotFound, "Not found"));
        }

        println!("[read] {}", name);
        Ok("a\nb\nc".as_bytes())
    }
    pub fn remove(&mut self, name: &str) -> Result<()> {
        if !self.exists(name)? {
            return Err(Error::new(ErrorKind::NotFound, "Not found"));
        }
        println!("[remove] {}", name);
        Ok(())
    }
    pub fn modified_at(&self, name: &str) -> Result<Duration> {
        if !self.exists(name)? {
            return Err(Error::new(ErrorKind::NotFound, "Not found"));
        }
        Ok(Duration::ZERO)
    }
    pub fn rename(&mut self, old: &str, new: &str) -> Result<()> {
        let modified_at = self.modified_at(old)?;
        let mut content = self.read(old)?;
        self.insert(new, &mut content, modified_at)?;
        self.remove(old)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        commit::{COMMIT_B_OFFSET, COMMIT_LEN},
        header::PSWD_MAGIC,
    };
    use std::io::Cursor;

    const PASSWORD: &str = "master";

    type TestIo = Cursor<Vec<u8>>;

    fn new_vault() -> Storage<TestIo> {
        Storage::init(Cursor::new(Vec::new()), PASSWORD).unwrap()
    }

    fn reopen(storage: Storage<TestIo>) -> Storage<TestIo> {
        Storage::open(Cursor::new(into_bytes(storage)), PASSWORD).unwrap()
    }

    fn into_bytes(storage: Storage<TestIo>) -> Vec<u8> {
        storage.into_inner().into_inner()
    }

    fn corrupt_slot(mut bytes: Vec<u8>, slot: CommitSlot) -> Vec<u8> {
        let start = slot.offset() as usize;
        bytes[start..start + COMMIT_LEN].fill(0);
        bytes
    }

    #[test]
    fn new_starts_with_empty_root() {
        let storage = new_vault();
        assert_eq!(storage.root(), 0);
        assert_eq!(storage.generation(), 0);

        let bytes = storage.into_inner().into_inner();
        assert!(bytes.len() as u64 >= COMMIT_B_OFFSET + COMMIT_LEN as u64);
        assert!(bytes[9..28].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn commits_survive_reopen() {
        let mut storage = new_vault();
        storage.commit_root(42).unwrap();

        let mut storage = reopen(storage);
        assert_eq!(storage.root(), 42);
        assert_eq!(storage.generation(), 1);

        storage.commit_root(43).unwrap();

        let storage = reopen(storage);
        assert_eq!(storage.root(), 43);
        assert_eq!(storage.generation(), 2);
    }

    #[test]
    fn corrupt_inactive_slot_is_ignored() {
        let bytes = corrupt_slot(into_bytes(new_vault()), CommitSlot::B);

        let storage = Storage::open(Cursor::new(bytes), PASSWORD).unwrap();
        assert_eq!(storage.root(), 0);
        assert_eq!(storage.generation(), 0);
    }

    #[test]
    fn both_corrupted_commits_are_rejected() {
        let bytes = corrupt_slot(into_bytes(new_vault()), CommitSlot::A);
        let bytes = corrupt_slot(bytes, CommitSlot::B);

        let error = Storage::open(Cursor::new(bytes), PASSWORD).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn init_rewrites_non_empty_backend() {
        let storage = Storage::init(Cursor::new(vec![0xffu8; 64]), PASSWORD).unwrap();
        assert_eq!(storage.root(), 0);
        assert_eq!(storage.generation(), 0);

        let bytes = storage.into_inner().into_inner();
        assert_eq!(&bytes[..PSWD_MAGIC.len()], &PSWD_MAGIC);
        assert!(bytes.len() as u64 >= COMMIT_B_OFFSET + COMMIT_LEN as u64);
    }
}
