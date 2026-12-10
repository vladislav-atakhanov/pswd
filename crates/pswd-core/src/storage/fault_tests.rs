//! Crash/fault injection for the transaction protocol.
//!
//! Writes and syncs are failed one operation at a time, without tearing a
//! single write. The resulting bytes must reopen to either the state before
//! the operation or the fully committed state after it.

use std::{
    io::{Cursor, Error, Read, Result, Seek, SeekFrom, Write},
    sync::OnceLock,
    time::Duration,
};

use crate::{Storage, StorageBackend, header::KdfParameters};

const PASSWORD: &str = "master";

struct FaultBackend {
    inner: Cursor<Vec<u8>>,
    writes: u64,
    syncs: u64,
    fail_write: Option<u64>,
    fail_sync: Option<u64>,
}

impl FaultBackend {
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            inner: Cursor::new(bytes),
            writes: 0,
            syncs: 0,
            fail_write: None,
            fail_sync: None,
        }
    }

    fn failing(mut self, fail_write: Option<u64>, fail_sync: Option<u64>) -> Self {
        self.fail_write = fail_write;
        self.fail_sync = fail_sync;
        self
    }

    fn snapshot_bytes(&self) -> Vec<u8> {
        self.inner.get_ref().clone()
    }

    fn into_bytes(self) -> Vec<u8> {
        self.inner.into_inner()
    }
}

impl Read for FaultBackend {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for FaultBackend {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        self.writes += 1;
        if self.fail_write == Some(self.writes) {
            return Err(Error::other("injected write failure"));
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> Result<()> {
        self.inner.flush()
    }
}

impl Seek for FaultBackend {
    fn seek(&mut self, position: SeekFrom) -> Result<u64> {
        self.inner.seek(position)
    }
}

impl StorageBackend for FaultBackend {
    fn sync(&mut self) -> Result<()> {
        self.syncs += 1;
        if self.fail_sync == Some(self.syncs) {
            return Err(Error::other("injected sync failure"));
        }
        self.inner.sync()
    }

    fn truncate(&mut self, len: u64) -> Result<()> {
        self.inner.truncate(len)
    }

    fn len(&self) -> Result<u64> {
        self.inner.len()
    }
}

type FaultStorage = Storage<FaultBackend>;

fn open(bytes: Vec<u8>) -> FaultStorage {
    Storage::open(FaultBackend::new(bytes), PASSWORD).unwrap()
}

fn open_with_failure(
    bytes: Vec<u8>,
    fail_write: Option<u64>,
    fail_sync: Option<u64>,
) -> FaultStorage {
    Storage::open(
        FaultBackend::new(bytes).failing(fail_write, fail_sync),
        PASSWORD,
    )
    .unwrap()
}

/// Empty vault with a deliberately cheap KDF, so repeated reopen checks stay fast.
fn empty_vault() -> Vec<u8> {
    static BASE: OnceLock<Vec<u8>> = OnceLock::new();
    BASE.get_or_init(|| {
        let mut storage = Storage::init(FaultBackend::new(Vec::new()), PASSWORD).unwrap();
        storage.header.kdf_parameters = KdfParameters {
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
        storage.into_inner().into_bytes()
    })
    .clone()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Record {
    name: String,
    modified_at: Duration,
    content: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Snapshot {
    root: u64,
    generation: u64,
    records: Vec<Record>,
}

fn snapshot<B: StorageBackend>(storage: &mut Storage<B>) -> Snapshot {
    let records = storage
        .search("")
        .unwrap()
        .into_iter()
        .map(|(name, modified_at)| {
            let mut content = Vec::new();
            storage
                .read(name.as_str())
                .unwrap()
                .read_to_end(&mut content)
                .unwrap();
            assert!(
                storage
                    .search(name.as_str())
                    .unwrap()
                    .iter()
                    .any(|(found, _)| found.as_str() == name.as_str())
            );
            Record {
                name: name.as_str().to_owned(),
                modified_at,
                content,
            }
        })
        .collect();
    Snapshot {
        root: storage.root(),
        generation: storage.generation(),
        records,
    }
}

fn put(storage: &mut FaultStorage, name: &str, content: &[u8], minutes: u64) -> Result<()> {
    let mut content = content;
    storage.insert(name, &mut content, Duration::from_secs(minutes * 60))
}

fn check_scenario(
    label: &str,
    setup: impl FnOnce(&mut FaultStorage),
    operation: impl Fn(&mut FaultStorage) -> Result<()>,
) {
    let mut storage = open(empty_vault());
    setup(&mut storage);
    let before = snapshot(&mut storage);
    let base = storage.backend.snapshot_bytes();
    storage.backend.writes = 0;
    storage.backend.syncs = 0;
    operation(&mut storage).unwrap();
    let after = snapshot(&mut storage);
    let backend = storage.into_inner();
    let (write_count, sync_count) = (backend.writes, backend.syncs);

    assert!(write_count > 0, "{label}: operation performed no writes");
    assert!(sync_count > 0, "{label}: operation performed no syncs");
    assert_ne!(before, after, "{label}: operation did not change state");

    for fail_write in 1..=write_count {
        let mut storage = open_with_failure(base.clone(), Some(fail_write), None);
        assert!(
            operation(&mut storage).is_err(),
            "{label}: injected write failure {fail_write} was not reached"
        );
        let actual = snapshot(&mut open(storage.into_inner().into_bytes()));
        assert!(
            actual == before || actual == after,
            "{label}: write failure {fail_write} left a partial state: {actual:?}"
        );
    }

    for fail_sync in 1..=sync_count {
        let mut storage = open_with_failure(base.clone(), None, Some(fail_sync));
        assert!(
            operation(&mut storage).is_err(),
            "{label}: injected sync failure {fail_sync} was not reached"
        );
        let actual = snapshot(&mut open(storage.into_inner().into_bytes()));
        assert!(
            actual == before || actual == after,
            "{label}: sync failure {fail_sync} left a partial state: {actual:?}"
        );
    }
}

#[test]
fn failed_commit_cannot_retry_with_reused_nonce() {
    for (fail_write, fail_sync) in [(Some(1), None), (None, Some(1))] {
        let mut storage = open_with_failure(empty_vault(), fail_write, fail_sync);
        assert!(storage.commit_root(42).is_err());

        let (writes, syncs) = (storage.backend.writes, storage.backend.syncs);
        assert!(storage.commit_root(43).is_err());
        assert_eq!(
            (storage.backend.writes, storage.backend.syncs),
            (writes, syncs)
        );
    }
}

#[test]
fn insert_faults_leave_before_or_after() {
    check_scenario(
        "insert",
        |_| {},
        |storage| put(storage, "alpha", b"secret", 2),
    );
}

#[test]
fn replace_faults_leave_before_or_after() {
    check_scenario(
        "replace",
        |storage| put(storage, "alpha", b"old", 1).unwrap(),
        |storage| put(storage, "alpha", b"new", 1),
    );
}

#[test]
fn replace_first_line_faults_leave_before_or_after() {
    check_scenario(
        "replace first line",
        |storage| put(storage, "alpha", b"old\ntail", 1).unwrap(),
        |storage| storage.replace_first_line("alpha", "new", Duration::from_secs(60)),
    );
}

#[test]
fn remove_faults_leave_before_or_after() {
    check_scenario(
        "remove",
        |storage| {
            put(storage, "alpha", b"one", 1).unwrap();
            put(storage, "beta", b"two", 2).unwrap();
        },
        |storage| storage.remove("alpha"),
    );
}

#[test]
fn case_only_rename_faults_leave_before_or_after() {
    check_scenario(
        "case-only rename",
        |storage| put(storage, "Alpha", b"secret", 1).unwrap(),
        |storage| storage.rename("Alpha", "alpha"),
    );
}

#[test]
fn rename_faults_leave_before_or_after() {
    check_scenario(
        "rename",
        |storage| {
            put(storage, "Alpha", b"secret", 1).unwrap();
            put(storage, "Gamma", b"other", 2).unwrap();
        },
        |storage| storage.rename("Alpha", "Beta"),
    );
}
