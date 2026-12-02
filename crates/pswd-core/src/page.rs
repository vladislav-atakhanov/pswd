use std::io::{Error, ErrorKind, Result, SeekFrom};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use getrandom::fill;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::StorageBackend;

pub const PAGE_SIZE: usize = 4096;
pub const DATA_START: u64 = 192;
const HEADER_LEN: usize = 1 + 8 + 4 + 24;
const TAG_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const LENGTH_LEN: usize = 2;
const CIPHER_AREA_LEN: usize = PAGE_SIZE - HEADER_LEN;
pub const MAX_PLAINTEXT: usize = CIPHER_AREA_LEN - TAG_LEN - LENGTH_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PageKind {
    TreeLeaf = 1,
    TreeInternal = 2,
    Data = 3,
}

impl PageKind {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::TreeLeaf),
            2 => Some(Self::TreeInternal),
            3 => Some(Self::Data),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

pub struct PageStore {
    tree_key: Zeroizing<[u8; 32]>,
    data_key: Zeroizing<[u8; 32]>,
    next_offset: u64,
}

impl PageStore {
    pub fn new<B: StorageBackend>(backend: &mut B, vault_key: &[u8; 32]) -> Result<Self> {
        let hkdf = Hkdf::<Sha256>::new(None, vault_key);
        let mut tree_key = Zeroizing::new([0u8; 32]);
        hkdf.expand(b"pswd-tree", tree_key.as_mut())
            .map_err(|_| Error::other("Could not derive tree page key"))?;
        let mut data_key = Zeroizing::new([0u8; 32]);
        hkdf.expand(b"pswd-data", data_key.as_mut())
            .map_err(|_| Error::other("Could not derive data page key"))?;

        let len = backend.len()?;
        let relative_len = len.max(DATA_START) - DATA_START;
        let next_offset = DATA_START
            .checked_add(
                relative_len
                    .checked_add(PAGE_SIZE as u64 - 1)
                    .map(|len| len / PAGE_SIZE as u64 * PAGE_SIZE as u64)
                    .ok_or_else(|| Error::new(ErrorKind::InvalidData, "Backend length overflow"))?,
            )
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "Backend length overflow"))?;

        Ok(Self {
            tree_key,
            data_key,
            next_offset,
        })
    }

    pub fn alloc_write<B: StorageBackend>(
        &mut self,
        backend: &mut B,
        kind: PageKind,
        generation: u64,
        chunk_index: u32,
        plaintext: &[u8],
    ) -> Result<u64> {
        if plaintext.len() > MAX_PLAINTEXT {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "Page plaintext too large",
            ));
        }

        let offset = self.next_offset;
        let next_offset = offset
            .checked_add(PAGE_SIZE as u64)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "Page offset overflow"))?;
        let mut nonce = [0u8; NONCE_LEN];
        fill(&mut nonce)?;

        let cipher = XChaCha20Poly1305::new(self.key(kind).as_ref().into());
        let plaintext_len = plaintext.len() as u16;
        let aad = page_aad(offset, kind, generation, chunk_index, plaintext_len);
        let encrypted = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::other("Could not encrypt page"))?;

        let mut page = [0u8; PAGE_SIZE];
        page[0] = kind.as_u8();
        page[1..9].copy_from_slice(&generation.to_le_bytes());
        page[9..13].copy_from_slice(&chunk_index.to_le_bytes());
        page[13..13 + NONCE_LEN].copy_from_slice(&nonce);
        page[HEADER_LEN..HEADER_LEN + encrypted.len()].copy_from_slice(&encrypted);
        page[PAGE_SIZE - LENGTH_LEN..].copy_from_slice(&plaintext_len.to_le_bytes());

        backend.seek(SeekFrom::Start(offset))?;
        backend.write_all(&page)?;
        self.next_offset = next_offset;
        Ok(offset)
    }

    pub fn read<B: StorageBackend>(
        &self,
        backend: &mut B,
        offset: u64,
        expected_kind: PageKind,
        expected_generation: u64,
        expected_chunk_index: u32,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if offset < DATA_START || !(offset - DATA_START).is_multiple_of(PAGE_SIZE as u64) {
            return Err(invalid_page());
        }
        let end = offset
            .checked_add(PAGE_SIZE as u64)
            .ok_or_else(invalid_page)?;
        if end > backend.len()? {
            return Err(invalid_page());
        }

        let mut page = [0u8; PAGE_SIZE];
        backend.seek(SeekFrom::Start(offset))?;
        backend.read_exact(&mut page).map_err(|e| {
            if e.kind() == ErrorKind::UnexpectedEof {
                invalid_page()
            } else {
                e
            }
        })?;

        let kind = PageKind::from_u8(page[0]).ok_or_else(invalid_page)?;
        let generation = u64::from_le_bytes(page[1..9].try_into().map_err(|_| invalid_page())?);
        let chunk_index = u32::from_le_bytes(page[9..13].try_into().map_err(|_| invalid_page())?);
        if (kind, generation, chunk_index)
            != (expected_kind, expected_generation, expected_chunk_index)
        {
            return Err(invalid_page());
        }

        let plaintext_len = u16::from_le_bytes(
            page[PAGE_SIZE - LENGTH_LEN..]
                .try_into()
                .map_err(|_| invalid_page())?,
        ) as usize;
        if plaintext_len > MAX_PLAINTEXT {
            return Err(invalid_page());
        }

        let encrypted_len = plaintext_len + TAG_LEN;
        let cipher = XChaCha20Poly1305::new(self.key(kind).as_ref().into());
        cipher
            .decrypt(
                XNonce::from_slice(&page[13..13 + NONCE_LEN]),
                Payload {
                    msg: &page[HEADER_LEN..HEADER_LEN + encrypted_len],
                    aad: &page_aad(offset, kind, generation, chunk_index, plaintext_len as u16),
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| invalid_page())
    }

    pub fn next_offset(&self) -> u64 {
        self.next_offset
    }

    pub(crate) fn generation_at<B: StorageBackend>(
        &self,
        backend: &mut B,
        offset: u64,
    ) -> Result<u64> {
        if offset < DATA_START || !(offset - DATA_START).is_multiple_of(PAGE_SIZE as u64) {
            return Err(invalid_page());
        }
        let end = offset.checked_add(9).ok_or_else(invalid_page)?;
        if end > backend.len()? {
            return Err(invalid_page());
        }
        let mut header = [0u8; 9];
        backend.seek(SeekFrom::Start(offset))?;
        backend.read_exact(&mut header).map_err(|error| {
            if error.kind() == ErrorKind::UnexpectedEof {
                invalid_page()
            } else {
                error
            }
        })?;
        Ok(u64::from_le_bytes(
            header[1..9].try_into().map_err(|_| invalid_page())?,
        ))
    }

    fn key(&self, kind: PageKind) -> &Zeroizing<[u8; 32]> {
        match kind {
            PageKind::TreeLeaf | PageKind::TreeInternal => &self.tree_key,
            PageKind::Data => &self.data_key,
        }
    }
}

fn page_aad(
    offset: u64,
    kind: PageKind,
    generation: u64,
    chunk_index: u32,
    plaintext_len: u16,
) -> [u8; 23] {
    let mut aad = [0u8; 23];
    aad[..8].copy_from_slice(&offset.to_le_bytes());
    aad[8] = kind.as_u8();
    aad[9..17].copy_from_slice(&generation.to_le_bytes());
    aad[17..21].copy_from_slice(&chunk_index.to_le_bytes());
    aad[21..].copy_from_slice(&plaintext_len.to_le_bytes());
    aad
}

fn invalid_page() -> Error {
    Error::new(ErrorKind::InvalidData, "Invalid or corrupted page")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const KEY: [u8; 32] = [42; 32];
    const GENERATION: u64 = 7;

    fn store() -> (Cursor<Vec<u8>>, PageStore) {
        let mut backend = Cursor::new(vec![0; DATA_START as usize]);
        let store = PageStore::new(&mut backend, &KEY).unwrap();
        (backend, store)
    }

    #[test]
    fn round_trip_all_page_kinds_and_max_payload() {
        let (mut backend, mut store) = store();
        for (kind, chunk) in [
            (PageKind::TreeLeaf, 0),
            (PageKind::TreeInternal, 0),
            (PageKind::Data, 4),
        ] {
            let data = vec![kind.as_u8(); MAX_PLAINTEXT];
            let offset = store
                .alloc_write(&mut backend, kind, GENERATION, chunk, &data)
                .unwrap();
            assert_eq!(
                store
                    .read(&mut backend, offset, kind, GENERATION, chunk)
                    .unwrap()
                    .as_slice(),
                data
            );
        }
    }

    #[test]
    fn tampered_page_fields_and_ciphertext_are_rejected() {
        let (mut backend, mut store) = store();
        let offset = store
            .alloc_write(&mut backend, PageKind::Data, GENERATION, 3, b"secret")
            .unwrap();
        let ciphertext_len = b"secret".len() + TAG_LEN;
        for byte in [0, 1, 9, 13, HEADER_LEN, HEADER_LEN + ciphertext_len - 1] {
            let mut bytes = backend.get_ref().clone();
            bytes[offset as usize + byte] ^= 1;
            let mut tampered = Cursor::new(bytes);
            let error = store
                .read(&mut tampered, offset, PageKind::Data, GENERATION, 3)
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
        }
    }

    #[test]
    fn expected_metadata_and_page_offset_are_authenticated() {
        let (mut backend, mut store) = store();
        let offset = store
            .alloc_write(&mut backend, PageKind::TreeLeaf, GENERATION, 0, b"tree")
            .unwrap();
        for (kind, generation, chunk) in [
            (PageKind::Data, GENERATION, 0),
            (PageKind::TreeLeaf, GENERATION + 1, 0),
            (PageKind::TreeLeaf, GENERATION, 1),
        ] {
            assert_eq!(
                store
                    .read(&mut backend, offset, kind, generation, chunk)
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidData
            );
        }
        assert_eq!(
            store
                .read(
                    &mut backend,
                    offset + PAGE_SIZE as u64,
                    PageKind::TreeLeaf,
                    GENERATION,
                    0,
                )
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(
            store
                .read(&mut backend, offset + 1, PageKind::TreeLeaf, GENERATION, 0)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
    }

    #[test]
    fn allocation_offsets_and_size_validation() {
        assert_eq!(DATA_START, 192);
        assert_eq!(crate::commit::COMMIT_A_OFFSET, 128);
        assert_eq!(crate::commit::COMMIT_B_OFFSET, 160);
        let (mut backend, mut store) = store();
        assert_eq!(store.next_offset(), DATA_START);
        let unaligned_backend = Cursor::new(vec![0; (DATA_START + 1) as usize]);
        assert_eq!(
            PageStore::new(&mut unaligned_backend.clone(), &KEY)
                .unwrap()
                .next_offset(),
            DATA_START + PAGE_SIZE as u64
        );
        let first = store
            .alloc_write(&mut backend, PageKind::Data, GENERATION, 0, b"one")
            .unwrap();
        assert_eq!(first, DATA_START);
        assert_eq!(store.next_offset(), first + PAGE_SIZE as u64);
        assert_eq!(
            store
                .alloc_write(
                    &mut backend,
                    PageKind::Data,
                    GENERATION,
                    0,
                    &vec![0; MAX_PLAINTEXT + 1],
                )
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }

    #[test]
    fn plaintext_is_not_stored_in_clear() {
        let (mut backend, mut store) = store();
        let plaintext = vec![0x5a; 256];
        let offset = store
            .alloc_write(&mut backend, PageKind::Data, GENERATION, 0, &plaintext)
            .unwrap() as usize;
        assert!(
            !backend.get_ref()[offset..offset + PAGE_SIZE]
                .windows(plaintext.len())
                .any(|window| window == plaintext)
        );
    }
}
