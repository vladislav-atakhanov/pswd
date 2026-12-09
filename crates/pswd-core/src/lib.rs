use std::{
    io::{Error, ErrorKind, Read, Result, SeekFrom},
    time::Duration,
};

mod backend;
mod commit;
mod data;
mod header;
mod page;
mod pass_name;
mod tree;

use crate::{commit::CommitRecord, header::Header};
use backend::StorageBackend;
use commit::CommitSlot;
pub use data::DataReader;
pub use header::KdfParameters;
pub(crate) use page::{DATA_START, MAX_PLAINTEXT, PAGE_SIZE, PageKind, PageStore};
pub use pass_name::PassName;

use zeroize::Zeroizing;
pub type Password = Zeroizing<String>;

/// Reads one commit slot, treating corrupt or truncated data as absent.
/// Other I/O errors are propagated instead of being silently ignored.
fn read_commit<B: StorageBackend>(
    backend: &mut B,
    vault_key: &[u8],
    slot: CommitSlot,
) -> Result<Option<CommitRecord>> {
    match CommitRecord::read_from(backend, vault_key, slot) {
        Ok(record) => Ok(Some(record)),
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::InvalidData | ErrorKind::UnexpectedEof
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

pub struct Storage<B: StorageBackend> {
    backend: B,
    header: Header,
    active_commit: CommitRecord,
    active_slot: CommitSlot,
    commit_failed: bool,
}

impl<B: StorageBackend> Storage<B> {
    /// Initializes a new container on `backend`.
    ///
    /// The container format is written starting at offset 0. Any existing
    /// contents are overwritten in the written regions but the backend is not
    /// truncated, so callers that need a fresh container should provide an
    /// empty backend (for example a newly created file).
    pub fn init(backend: B, master_password: &str) -> Result<Self> {
        Self::init_with_kdf_parameters(
            backend,
            master_password,
            KdfParameters {
                memory_cost: 64 * 1024,
                time_cost: 3,
                parallelism: 1,
            },
        )
    }

    pub fn init_with_kdf_parameters(
        mut backend: B,
        master_password: &str,
        kdf_parameters: KdfParameters,
    ) -> Result<Self> {
        kdf_parameters.validate()?;
        backend.seek(SeekFrom::Start(0))?;

        let mut header = Header::new()?;
        header.kdf_parameters = kdf_parameters;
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
            commit_failed: false,
        })
    }

    pub fn open(mut backend: B, master_password: &str) -> Result<Self> {
        backend.seek(SeekFrom::Start(0))?;
        let header = Header::read_from(&mut backend, master_password)?;

        backend.seek(SeekFrom::Start(CommitSlot::A.offset()))?;
        let first = read_commit(&mut backend, header.vault_key.as_slice(), CommitSlot::A)?;
        backend.seek(SeekFrom::Start(CommitSlot::B.offset()))?;
        let second = read_commit(&mut backend, header.vault_key.as_slice(), CommitSlot::B)?;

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
            commit_failed: false,
        })
    }

    pub fn commit_root(&mut self, new_root: u64) -> Result<()> {
        self.ensure_commit_healthy()?;
        let generation = self
            .active_commit
            .generation()
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "generation overflow"))?;
        let slot = self.active_slot.other();
        let record =
            CommitRecord::new(new_root, generation, self.header.vault_key.as_slice(), slot)?;

        self.persist_commit(record, slot)
    }

    fn ensure_commit_healthy(&self) -> Result<()> {
        if self.commit_failed {
            return Err(Error::other(
                "Commit write failed; reopen storage before writing again",
            ));
        }
        Ok(())
    }

    fn persist_commit(&mut self, record: CommitRecord, slot: CommitSlot) -> Result<()> {
        if let Err(error) = record
            .write_to(&mut self.backend, slot.offset())
            .and_then(|()| self.backend.sync())
        {
            self.commit_failed = true;
            return Err(error);
        }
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

    /// Restores the previous commit if the active root or its live data is corrupt.
    /// Returns `true` when the previous snapshot was promoted.
    pub fn recover(&mut self) -> Result<bool> {
        self.ensure_commit_healthy()?;
        let active_error = match self.validate_root(self.active_commit.root()) {
            Ok(()) => return Ok(false),
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::InvalidData | ErrorKind::UnexpectedEof
                ) =>
            {
                error
            }
            Err(error) => return Err(error),
        };

        let fallback_slot = self.active_slot.other();
        self.backend.seek(SeekFrom::Start(fallback_slot.offset()))?;
        let Some(fallback) = read_commit(
            &mut self.backend,
            self.header.vault_key.as_slice(),
            fallback_slot,
        )?
        else {
            return Err(active_error);
        };
        if fallback.generation() >= self.active_commit.generation() {
            return Err(active_error);
        }
        match self.validate_root(fallback.root()) {
            Ok(()) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::InvalidData | ErrorKind::UnexpectedEof
                ) =>
            {
                return Err(active_error);
            }
            Err(error) => return Err(error),
        }

        let generation = self
            .active_commit
            .generation()
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "generation overflow"))?;
        let record = CommitRecord::new(
            fallback.root(),
            generation,
            self.header.vault_key.as_slice(),
            self.active_slot,
        )?;
        self.persist_commit(record, self.active_slot)?;
        Ok(true)
    }

    fn validate_root(&mut self, root: u64) -> Result<()> {
        let page_store = PageStore::new(&mut self.backend, &self.header.vault_key)?;
        tree::live_bytes(&mut self.backend, &page_store, root)?;
        for entry in tree::scan_prefix(&mut self.backend, &page_store, root, "")? {
            let mut reader = data::read(
                &mut self.backend,
                &self.header.vault_key,
                entry.offset,
                entry.length,
            )?;
            std::io::copy(&mut reader, &mut std::io::sink())?;
        }
        Ok(())
    }

    /// Bytes reachable from the active root: header, commit slots, live tree
    /// pages and the data records of live entries. The rest of the file is
    /// garbage left behind by the append-only writes.
    pub fn live_bytes(&mut self) -> Result<u64> {
        let root = self.root();
        let page_store = PageStore::new(&mut self.backend, &self.header.vault_key)?;
        tree::live_bytes(&mut self.backend, &page_store, root)
    }

    pub fn into_inner(self) -> B {
        self.backend
    }
}

impl<B: StorageBackend> Storage<B> {
    fn entry(&mut self, name: &str) -> Result<Option<tree::TreeEntry>> {
        let root = self.root();
        let page_store = PageStore::new(&mut self.backend, &self.header.vault_key)?;
        tree::lookup(&mut self.backend, &page_store, root, name)
    }

    fn read_entry(&mut self, entry: &tree::TreeEntry) -> Result<DataReader<'_, B>> {
        data::read(
            &mut self.backend,
            &self.header.vault_key,
            entry.offset,
            entry.length,
        )
    }

    pub fn exists(&mut self, name: &str) -> Result<bool> {
        Ok(self.entry(name)?.is_some())
    }

    pub fn insert(
        &mut self,
        name: &str,
        reader: &mut impl Read,
        since_epoch: Duration,
    ) -> Result<()> {
        self.ensure_commit_healthy()?;
        let modified_at = u32::try_from(since_epoch.as_secs() / 60)
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "timestamp overflow"))?;
        self.insert_reader(name, reader, modified_at)
    }

    /// Replaces the first line of an entry and stores the updated content.
    pub fn replace_first_line(
        &mut self,
        name: &str,
        first_line: &str,
        since_epoch: Duration,
    ) -> Result<()> {
        self.ensure_commit_healthy()?;
        let modified_at = u32::try_from(since_epoch.as_secs() / 60)
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "timestamp overflow"))?;
        let entry = self
            .entry(name)?
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "Not found"))?;
        let rollback = self.backend.len()?;
        let (data, content_hash) = data::write_replacing_first_line(
            &mut self.backend,
            &self.header.vault_key,
            data::DataRef {
                offset: entry.offset,
                length: entry.length,
            },
            first_line.as_bytes(),
        )?;
        self.finish_insert(name, data, content_hash, modified_at, rollback)
    }

    fn insert_reader(
        &mut self,
        name: &str,
        reader: &mut impl Read,
        modified_at: u32,
    ) -> Result<()> {
        let rollback = self.backend.len()?;
        let (data, content_hash) =
            data::write_from_reader(&mut self.backend, &self.header.vault_key, reader)?;
        self.finish_insert(name, data, content_hash, modified_at, rollback)
    }

    fn finish_insert(
        &mut self,
        name: &str,
        data: data::DataRef,
        content_hash: [u8; 32],
        modified_at: u32,
        rollback: u64,
    ) -> Result<()> {
        let existing = self.entry(name)?;
        if let Some(entry) = &existing
            && entry.name.as_str() == name
            && entry.modified_at == modified_at
            && entry.length == data.length
        {
            let (existing_length, existing_hash) = data::hash_reader(&mut self.read_entry(entry)?)?;
            if existing_length == data.length && existing_hash == content_hash {
                self.backend.truncate(rollback)?;
                self.backend.seek(SeekFrom::Start(rollback))?;
                return Ok(());
            }
        }

        let generation = self
            .generation()
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "generation overflow"))?;
        let root = self.root();
        self.backend.sync()?;
        let mut page_store = PageStore::new(&mut self.backend, &self.header.vault_key)?;
        let new_root = tree::upsert_at(
            &mut self.backend,
            &mut page_store,
            root,
            generation,
            tree::TreeEntry {
                name: PassName::new(name),
                modified_at,
                offset: data.offset,
                length: data.length,
            },
        )?;
        self.backend.sync()?;
        self.commit_root(new_root)
    }

    pub fn oldest(&mut self) -> Result<(PassName, Duration)> {
        let root = self.root();
        let page_store = PageStore::new(&mut self.backend, &self.header.vault_key)?;
        tree::oldest(&mut self.backend, &page_store, root)?
            .map(|entry| {
                (
                    entry.name,
                    Duration::from_secs(u64::from(entry.modified_at) * 60),
                )
            })
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "Storage is empty"))
    }

    pub fn search(&mut self, query: &str) -> Result<Vec<(PassName, Duration)>> {
        self.search_iter(query)?.collect()
    }

    /// Lazily yields matching entries in key order, one tree leaf at a time.
    pub fn search_iter(
        &mut self,
        query: &str,
    ) -> Result<impl Iterator<Item = Result<(PassName, Duration)>> + '_> {
        let root = self.root();
        let page_store = PageStore::new(&mut self.backend, &self.header.vault_key)?;
        Ok(
            tree::scan_prefix_iter(&mut self.backend, page_store, root, query)?.map(|entry| {
                entry.map(|entry| {
                    (
                        entry.name,
                        Duration::from_secs(u64::from(entry.modified_at) * 60),
                    )
                })
            }),
        )
    }

    pub fn read(&mut self, name: &str) -> Result<DataReader<'_, B>> {
        let entry = self
            .entry(name)?
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "Not found"))?;
        self.read_entry(&entry)
    }

    pub fn remove(&mut self, name: &str) -> Result<()> {
        self.ensure_commit_healthy()?;
        if self.entry(name)?.is_none() {
            return Err(Error::new(ErrorKind::NotFound, "Not found"));
        }
        let generation = self
            .generation()
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "generation overflow"))?;
        let root = self.root();
        let mut page_store = PageStore::new(&mut self.backend, &self.header.vault_key)?;
        let new_root = tree::remove_at(&mut self.backend, &mut page_store, root, generation, name)?;
        self.backend.sync()?;
        self.commit_root(new_root)
    }

    pub fn modified_at(&mut self, name: &str) -> Result<Duration> {
        self.entry(name)?
            .map(|entry| Duration::from_secs(u64::from(entry.modified_at) * 60))
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "Not found"))
    }

    pub fn rename(&mut self, old: &str, new: &str) -> Result<()> {
        self.ensure_commit_healthy()?;
        let entry = self
            .entry(old)?
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "Not found"))?;
        let new_name = PassName::new(new);
        if entry.name.as_str() == new {
            return Ok(());
        }
        let generation = self
            .generation()
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "generation overflow"))?;
        let mut page_store = PageStore::new(&mut self.backend, &self.header.vault_key)?;
        let mut root = self.root();
        if entry.name.normalized() != new_name.normalized() {
            root = tree::remove_at(&mut self.backend, &mut page_store, root, generation, old)?;
        }
        root = tree::upsert_at(
            &mut self.backend,
            &mut page_store,
            root,
            generation,
            tree::TreeEntry {
                name: new_name,
                ..entry
            },
        )?;
        self.backend.sync()?;
        self.commit_root(root)
    }
}

/// Copies every entry from `src` into `dst`, preserving names and
/// modification times. Append-only garbage accumulated in `src` is not
/// copied: the data records and the whole tree are rebuilt in one pass, so
/// `dst` ends up compacted. A fresh container should be passed as `dst`
/// (for example one made with [`Storage::init`]).
pub fn copy_all<B1: StorageBackend, B2: StorageBackend>(
    src: &mut Storage<B1>,
    dst: &mut Storage<B2>,
) -> Result<()> {
    dst.ensure_commit_healthy()?;
    let entries = src.search("")?;
    if entries.is_empty() {
        return Ok(());
    }

    let src_key = data::data_key(&src.header.vault_key)?;
    let dst_key = data::data_key(&dst.header.vault_key)?;
    let mut tree_entries = Vec::with_capacity(entries.len());
    for (name, modified_at) in entries {
        let entry = src
            .entry(name.as_str())?
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "Not found"))?;
        let mut reader =
            data::read_with_key(&mut src.backend, &src_key, entry.offset, entry.length)?;
        let (data, _) = data::write_from_reader_with_key(&mut dst.backend, &dst_key, &mut reader)?;
        let modified_at = u32::try_from(modified_at.as_secs() / 60)
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "timestamp overflow"))?;
        tree_entries.push(tree::TreeEntry {
            name,
            modified_at,
            offset: data.offset,
            length: data.length,
        });
    }
    dst.backend.sync()?;

    let generation = dst
        .generation()
        .checked_add(1)
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "generation overflow"))?;
    let mut page_store = PageStore::new(&mut dst.backend, &dst.header.vault_key)?;
    let root = tree::build_tree(&mut dst.backend, &mut page_store, generation, tree_entries)?;
    dst.backend.sync()?;
    dst.commit_root(root)
}

#[cfg(test)]
mod fault_tests;
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        commit::{COMMIT_B_OFFSET, COMMIT_LEN},
        header::PSWD_MAGIC,
    };
    use std::{
        io::{Cursor, Seek},
        sync::OnceLock,
    };

    const PASSWORD: &str = "master";

    type TestIo = Cursor<Vec<u8>>;

    fn empty_vault_bytes() -> &'static [u8] {
        static BASE: OnceLock<Vec<u8>> = OnceLock::new();
        BASE.get_or_init(|| {
            let mut storage = Storage::init(Cursor::new(Vec::new()), PASSWORD).unwrap();
            storage.header.kdf_parameters = header::KdfParameters {
                memory_cost: 8,
                time_cost: 1,
                parallelism: 1,
            };
            storage.backend.seek(SeekFrom::Start(0)).unwrap();
            storage
                .header
                .write_all(&mut storage.backend, PASSWORD)
                .unwrap();
            storage.backend.sync().unwrap();
            into_bytes(storage)
        })
    }

    fn new_vault() -> Storage<TestIo> {
        Storage::open(Cursor::new(empty_vault_bytes().to_vec()), PASSWORD).unwrap()
    }

    fn reopen(storage: Storage<TestIo>) -> Storage<TestIo> {
        Storage::open(Cursor::new(into_bytes(storage)), PASSWORD).unwrap()
    }

    fn into_bytes(storage: Storage<TestIo>) -> Vec<u8> {
        storage.into_inner().into_inner()
    }

    fn into_bytes_ref(storage: &Storage<TestIo>) -> Vec<u8> {
        storage.backend.get_ref().clone()
    }

    fn corrupt_slot(mut bytes: Vec<u8>, slot: CommitSlot) -> Vec<u8> {
        let start = slot.offset() as usize;
        bytes[start..start + COMMIT_LEN].fill(0);
        bytes
    }

    #[test]
    #[ignore = "uses production Argon2 parameters"]
    fn default_kdf_vault_round_trip() {
        let storage = Storage::init(Cursor::new(Vec::new()), PASSWORD).unwrap();
        let bytes = into_bytes(storage);
        let storage = Storage::open(Cursor::new(bytes), PASSWORD).unwrap();
        assert_eq!(
            storage.header.kdf_parameters,
            header::KdfParameters {
                memory_cost: 64 * 1024,
                time_cost: 3,
                parallelism: 1,
            }
        );
        assert_eq!(storage.root(), 0);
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
    fn truncated_inactive_slot_is_ignored() {
        let mut bytes = into_bytes(new_vault());
        bytes.truncate(CommitSlot::B.offset() as usize + COMMIT_LEN / 2);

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
    fn recover_promotes_previous_root_when_active_page_is_corrupt() {
        let mut storage = new_vault();
        storage
            .insert("alpha", &mut b"old".as_slice(), Duration::ZERO)
            .unwrap();
        storage
            .insert("alpha", &mut b"new".as_slice(), Duration::from_secs(60))
            .unwrap();
        let active_root = storage.root() as usize;
        let mut bytes = into_bytes(storage);
        bytes[active_root] ^= 1;

        let mut storage = Storage::open(Cursor::new(bytes), PASSWORD).unwrap();
        assert!(storage.recover().unwrap());
        assert_eq!(storage.generation(), 3);
        assert_eq!(read_to_string(storage.read("alpha").unwrap()), "old");
        assert!(!storage.recover().unwrap());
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

    fn read_to_string(mut reader: impl Read) -> String {
        let mut out = String::new();
        reader.read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn open_empty_vault_is_empty() {
        let mut storage = reopen(new_vault());
        assert_eq!(storage.root(), 0);
        assert_eq!(storage.generation(), 0);
        assert!(storage.search("").unwrap().is_empty());
        assert_eq!(storage.oldest().unwrap_err().kind(), ErrorKind::NotFound);
    }

    #[test]
    fn live_bytes_of_empty_vault_is_data_start() {
        let mut storage = new_vault();
        assert_eq!(storage.live_bytes().unwrap(), DATA_START);
        assert_eq!(into_bytes_ref(&storage).len() as u64, DATA_START);
    }

    #[test]
    fn live_bytes_never_exceeds_file_length() {
        let mut storage = new_vault();
        for (name, content) in [("alpha", "one"), ("beta", "two"), ("gamma", "three")] {
            storage
                .insert(name, &mut content.as_bytes(), Duration::ZERO)
                .unwrap();
            assert!(storage.live_bytes().unwrap() <= into_bytes_ref(&storage).len() as u64);
        }
    }

    #[test]
    fn overwriting_grows_the_file_but_not_live_bytes() {
        let mut storage = new_vault();
        storage
            .insert("alpha", &mut b"v0".as_slice(), Duration::ZERO)
            .unwrap();
        let live = storage.live_bytes().unwrap();
        let size = into_bytes_ref(&storage).len();

        for value in ["v1", "v2", "v3", "v4", "v5"] {
            storage
                .insert("alpha", &mut value.as_bytes(), Duration::ZERO)
                .unwrap();
        }

        assert!(into_bytes_ref(&storage).len() > size);
        assert_eq!(storage.live_bytes().unwrap(), live);
    }

    #[test]
    fn first_insert_has_no_garbage_then_overwrite_adds_garbage() {
        let mut storage = new_vault();
        storage
            .insert("alpha", &mut b"v0".as_slice(), Duration::ZERO)
            .unwrap();
        assert_eq!(
            storage.live_bytes().unwrap(),
            into_bytes_ref(&storage).len() as u64
        );

        storage
            .insert("alpha", &mut b"v1".as_slice(), Duration::ZERO)
            .unwrap();
        assert!(into_bytes_ref(&storage).len() as u64 > storage.live_bytes().unwrap());
    }

    #[test]
    fn storage_insert_read_exists_round_trip() {
        let mut storage = new_vault();
        assert!(!storage.exists("alpha").unwrap());
        storage
            .insert("alpha", &mut "secret".as_bytes(), Duration::from_secs(120))
            .unwrap();
        assert!(storage.exists("alpha").unwrap());
        assert_eq!(read_to_string(storage.read("alpha").unwrap()), "secret");
        assert_eq!(
            storage.modified_at("alpha").unwrap(),
            Duration::from_secs(120)
        );

        let storage = reopen(storage);
        let mut storage = storage;
        assert_eq!(read_to_string(storage.read("alpha").unwrap()), "secret");
        assert_eq!(storage.generation(), 1);
    }

    #[test]
    fn replace_first_line_preserves_tail_and_newline_behavior() {
        for (original, replacement, expected) in [
            (b"old\ntail\n".as_slice(), "new", b"new\ntail\n".as_slice()),
            (b"old\ntail".as_slice(), "new\n", b"new\ntail".as_slice()),
            (b"old".as_slice(), "new", b"new\n".as_slice()),
            (b"".as_slice(), "new", b"new\n".as_slice()),
        ] {
            let mut storage = new_vault();
            let mut original = original;
            storage
                .insert("alpha", &mut original, Duration::ZERO)
                .unwrap();
            storage
                .replace_first_line("alpha", replacement, Duration::ZERO)
                .unwrap();
            let mut actual = Vec::new();
            storage
                .read("alpha")
                .unwrap()
                .read_to_end(&mut actual)
                .unwrap();
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn replace_first_line_streams_entries_across_chunk_boundaries() {
        let tail = "t".repeat(PAGE_SIZE * 3 + 17);
        let cases = [
            (format!("old\n{tail}"), format!("new\n{tail}")),
            (
                format!("{}\ntail", "x".repeat(PAGE_SIZE * 2 + 5)),
                "new\ntail".to_owned(),
            ),
            // Without a newline the whole old content is the first line.
            ("x".repeat(PAGE_SIZE * 2 + 5), "new\n".to_owned()),
        ];
        for (original, expected) in cases {
            let mut storage = new_vault();
            storage
                .insert("alpha", &mut original.as_bytes(), Duration::ZERO)
                .unwrap();
            storage
                .replace_first_line("alpha", "new", Duration::ZERO)
                .unwrap();
            assert_eq!(read_to_string(storage.read("alpha").unwrap()), expected);
        }
    }

    #[test]
    fn replace_first_line_with_same_content_is_a_byte_for_byte_noop() {
        let mut storage = new_vault();
        storage
            .insert("alpha", &mut b"old\ntail".as_slice(), Duration::ZERO)
            .unwrap();
        let bytes_before = into_bytes_ref(&storage);
        let generation_before = storage.generation();
        storage
            .replace_first_line("alpha", "old", Duration::ZERO)
            .unwrap();
        assert_eq!(storage.generation(), generation_before);
        assert_eq!(into_bytes_ref(&storage), bytes_before);
        assert_eq!(read_to_string(storage.read("alpha").unwrap()), "old\ntail");
    }

    #[test]
    fn noop_insert_of_empty_entry_keeps_storage_bytes() {
        let mut storage = new_vault();
        storage
            .insert("alpha", &mut b"".as_slice(), Duration::ZERO)
            .unwrap();
        let bytes_before = into_bytes_ref(&storage);
        storage
            .insert("alpha", &mut b"".as_slice(), Duration::ZERO)
            .unwrap();
        assert_eq!(into_bytes_ref(&storage), bytes_before);
        assert_eq!(read_to_string(storage.read("alpha").unwrap()), "");
    }

    #[test]
    fn storage_remove_and_not_found() {
        let mut storage = new_vault();
        storage
            .insert("alpha", &mut "secret".as_bytes(), Duration::ZERO)
            .unwrap();
        storage.remove("alpha").unwrap();
        assert!(!storage.exists("alpha").unwrap());
        let err = storage.remove("alpha").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        let err = storage.read("alpha").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn storage_search_min_and_order() {
        let mut storage = new_vault();
        storage
            .insert("Beta", &mut b"b".as_slice(), Duration::from_secs(120))
            .unwrap();
        storage
            .insert("alpha", &mut b"a".as_slice(), Duration::from_secs(60))
            .unwrap();
        storage
            .insert("betamax", &mut b"bx".as_slice(), Duration::from_secs(180))
            .unwrap();
        let names: Vec<_> = storage
            .search("be")
            .unwrap()
            .into_iter()
            .map(|(name, _)| name.as_str().to_owned())
            .collect();
        assert_eq!(names, ["Beta", "betamax"]);
        let (name, at) = storage.oldest().unwrap();
        assert_eq!(name.as_str(), "alpha");
        assert_eq!(at, Duration::from_secs(60));
    }

    #[test]
    fn storage_rename_replace_and_noop_generation() {
        let mut storage = new_vault();
        storage
            .insert("Alpha", &mut b"one".as_slice(), Duration::from_secs(60))
            .unwrap();
        let generation_before = storage.generation();
        let root_before = storage.root();
        let bytes_before = into_bytes_ref(&storage);
        storage
            .insert("Alpha", &mut b"one".as_slice(), Duration::from_secs(60))
            .unwrap();
        assert_eq!(storage.generation(), generation_before);
        assert_eq!(storage.root(), root_before);
        assert_eq!(into_bytes_ref(&storage), bytes_before);

        storage
            .insert("Alpha", &mut b"two".as_slice(), Duration::from_secs(60))
            .unwrap();
        assert_eq!(storage.generation(), generation_before + 1);
        assert_eq!(read_to_string(storage.read("Alpha").unwrap()), "two");

        let generation_before = storage.generation();
        storage.rename("Alpha", "Beta").unwrap();
        assert_eq!(storage.generation(), generation_before + 1);
        assert!(!storage.exists("Alpha").unwrap());
        assert_eq!(read_to_string(storage.read("Beta").unwrap()), "two");

        let generation_before = storage.generation();
        storage.rename("Beta", "beta").unwrap();
        assert_eq!(storage.generation(), generation_before + 1);
        assert_eq!(read_to_string(storage.read("beta").unwrap()), "two");

        let generation_before = storage.generation();
        let root_before = storage.root();
        let bytes_before = into_bytes_ref(&storage);
        storage.rename("beta", "beta").unwrap();
        assert_eq!(storage.generation(), generation_before);
        assert_eq!(storage.root(), root_before);
        assert_eq!(into_bytes_ref(&storage), bytes_before);

        let names: Vec<_> = storage
            .search("")
            .unwrap()
            .into_iter()
            .map(|(name, _)| name.as_str().to_owned())
            .collect();
        assert_eq!(names, ["beta"]);
    }

    #[test]
    fn copy_all_from_empty_storage_leaves_dst_empty() {
        let mut src = new_vault();
        assert!(src.search("").unwrap().is_empty());
        let mut dst = new_vault();
        copy_all(&mut src, &mut dst).unwrap();
        assert!(dst.search("").unwrap().is_empty());
        assert_eq!(dst.generation(), 0);
        assert_eq!(dst.root(), 0);
    }

    #[test]
    fn copy_all_round_trip_preserves_entries_and_resets_generation() {
        let mut src = new_vault();
        src.insert("alpha", &mut b"one".as_slice(), Duration::from_secs(60))
            .unwrap();
        src.insert("beta", &mut b"two".as_slice(), Duration::from_secs(120))
            .unwrap();
        src.insert("gamma", &mut b"three".as_slice(), Duration::from_secs(180))
            .unwrap();

        let expected: Vec<_> = src.search("").unwrap();
        let contents: Vec<_> = expected
            .iter()
            .map(|(name, _)| read_to_string(src.read(name.as_str()).unwrap()))
            .collect();

        let mut dst = new_vault();
        copy_all(&mut src, &mut dst).unwrap();

        let got: Vec<_> = dst.search("").unwrap();
        assert_eq!(
            got.iter()
                .map(|(n, a)| (n.as_str(), *a))
                .collect::<Vec<_>>(),
            expected
                .iter()
                .map(|(n, a)| (n.as_str(), *a))
                .collect::<Vec<_>>()
        );
        for ((name, _), content) in got.iter().zip(contents.iter()) {
            assert_eq!(read_to_string(dst.read(name.as_str()).unwrap()), *content);
        }
        // The whole tree is rebuilt in one commit, so the old append-only
        // growth is discarded and the generation resets to a single step.
        assert_eq!(dst.generation(), 1);
        assert_ne!(dst.root(), 0);
        assert!(into_bytes_ref(&dst).len() <= into_bytes_ref(&src).len());
    }

    #[test]
    fn copy_all_compacts_away_redundant_versions() {
        let mut src = new_vault();
        for i in 0..10 {
            let content = format!("v{i}");
            src.insert("alpha", &mut content.as_bytes(), Duration::ZERO)
                .unwrap();
        }
        let before = into_bytes_ref(&src).len();

        let mut dst = new_vault();
        copy_all(&mut src, &mut dst).unwrap();

        let after = into_bytes_ref(&dst).len();
        assert!(
            after < before,
            "compacted copy should be smaller: {after} < {before}"
        );
        assert_eq!(dst.search("").unwrap().len(), 1);
    }
}
