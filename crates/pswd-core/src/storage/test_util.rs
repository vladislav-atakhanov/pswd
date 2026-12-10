use super::*;
use crate::{
    commit::{COMMIT_LEN, CommitSlot},
    header,
};
use std::{
    io::{Cursor, Read, Seek},
    sync::OnceLock,
};

pub(super) const PASSWORD: &str = "master";

pub(super) type TestIo = Cursor<Vec<u8>>;

pub(super) fn empty_vault_bytes() -> &'static [u8] {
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

pub(super) fn new_vault() -> Storage<TestIo> {
    Storage::open(Cursor::new(empty_vault_bytes().to_vec()), PASSWORD).unwrap()
}

pub(super) fn reopen(storage: Storage<TestIo>) -> Storage<TestIo> {
    Storage::open(Cursor::new(into_bytes(storage)), PASSWORD).unwrap()
}

pub(super) fn into_bytes(storage: Storage<TestIo>) -> Vec<u8> {
    storage.into_inner().into_inner()
}

pub(super) fn into_bytes_ref(storage: &Storage<TestIo>) -> Vec<u8> {
    storage.backend.get_ref().clone()
}

pub(super) fn corrupt_slot(mut bytes: Vec<u8>, slot: CommitSlot) -> Vec<u8> {
    let start = slot.offset() as usize;
    bytes[start..start + COMMIT_LEN].fill(0);
    bytes
}

pub(super) fn read_to_string(mut reader: impl Read) -> String {
    let mut out = String::new();
    reader.read_to_string(&mut out).unwrap();
    out
}
