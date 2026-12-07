use std::io::{Error, ErrorKind, Result, SeekFrom};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use getrandom::fill;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{DATA_START, StorageBackend};

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const INFO: &[u8] = b"pswd-data";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataRef {
    pub offset: u64,
    pub length: u64,
}

pub fn write<B: StorageBackend>(
    backend: &mut B,
    vault_key: &[u8; 32],
    plaintext: &[u8],
) -> Result<DataRef> {
    write_with_key(backend, &*data_key(vault_key)?, plaintext)
}

pub(crate) fn write_with_key<B: StorageBackend>(
    backend: &mut B,
    key: &[u8; 32],
    plaintext: &[u8],
) -> Result<DataRef> {
    if plaintext.is_empty() {
        return Ok(DataRef {
            offset: 0,
            length: 0,
        });
    }

    let offset = backend.len()?;
    let length = u64::try_from(plaintext.len())
        .map_err(|_| Error::new(ErrorKind::InvalidInput, "Data is too large"))?;
    let mut nonce = [0u8; NONCE_LEN];
    fill(&mut nonce)?;

    let cipher = XChaCha20Poly1305::new(key.into());
    let encrypted = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &data_aad(offset, length),
            },
        )
        .map_err(|_| Error::other("Could not encrypt data"))?;

    let mut record = Vec::with_capacity(NONCE_LEN + encrypted.len());
    record.extend_from_slice(&nonce);
    record.extend_from_slice(&encrypted);

    backend.seek(SeekFrom::Start(offset))?;
    backend.write_all(&record)?;
    Ok(DataRef { offset, length })
}

pub fn read<B: StorageBackend>(
    backend: &mut B,
    vault_key: &[u8; 32],
    offset: u64,
    length: u64,
) -> Result<Zeroizing<Vec<u8>>> {
    read_with_key(backend, &*data_key(vault_key)?, offset, length)
}

pub(crate) fn read_with_key<B: StorageBackend>(
    backend: &mut B,
    key: &[u8; 32],
    offset: u64,
    length: u64,
) -> Result<Zeroizing<Vec<u8>>> {
    if length == 0 {
        return if offset == 0 {
            Ok(Zeroizing::new(Vec::new()))
        } else {
            Err(invalid_data())
        };
    }
    if offset < DATA_START {
        return Err(invalid_data());
    }

    let record_len = length
        .checked_add(NONCE_LEN as u64 + TAG_LEN as u64)
        .ok_or_else(invalid_data)?;
    let end = offset.checked_add(record_len).ok_or_else(invalid_data)?;
    if end > backend.len()? {
        return Err(invalid_data());
    }

    let record_len = usize::try_from(record_len).map_err(|_| invalid_data())?;
    let mut record = vec![0u8; record_len];
    backend.seek(SeekFrom::Start(offset))?;
    backend.read_exact(&mut record).map_err(|error| {
        if error.kind() == ErrorKind::UnexpectedEof {
            invalid_data()
        } else {
            error
        }
    })?;

    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(
            XNonce::from_slice(&record[..NONCE_LEN]),
            Payload {
                msg: &record[NONCE_LEN..],
                aad: &data_aad(offset, length),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| invalid_data())
}

pub(crate) fn data_key(vault_key: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let hkdf = Hkdf::<Sha256>::new(None, vault_key);
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf.expand(INFO, key.as_mut())
        .map_err(|_| Error::other("Could not derive data key"))?;
    Ok(key)
}

fn data_aad(offset: u64, length: u64) -> [u8; 25] {
    let mut aad = [0u8; 25];
    aad[..INFO.len()].copy_from_slice(INFO);
    aad[INFO.len()..INFO.len() + 8].copy_from_slice(&offset.to_le_bytes());
    aad[INFO.len() + 8..].copy_from_slice(&length.to_le_bytes());
    aad
}

fn invalid_data() -> Error {
    Error::new(ErrorKind::InvalidData, "Invalid or corrupted data record")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    use crate::{MAX_PLAINTEXT, PAGE_SIZE};

    const KEY: [u8; 32] = [42; 32];

    fn backend() -> Cursor<Vec<u8>> {
        Cursor::new(vec![0; DATA_START as usize])
    }

    fn round_trip(data: &[u8]) {
        let mut backend = backend();
        let before = backend.len().unwrap();
        let record = write(&mut backend, &KEY, data).unwrap();
        if data.is_empty() {
            assert_eq!((record.offset, record.length), (0, 0));
            assert_eq!(backend.len().unwrap(), before);
            return;
        }
        assert_eq!(record.offset, before);
        assert_eq!(record.length, data.len() as u64);
        assert_eq!(
            backend.len().unwrap(),
            before + NONCE_LEN as u64 + data.len() as u64 + TAG_LEN as u64
        );
        assert_eq!(
            read(&mut backend, &KEY, record.offset, record.length)
                .unwrap()
                .as_slice(),
            data
        );
    }

    #[test]
    fn round_trips_empty_short_and_unaligned_boundaries() {
        for length in [
            0,
            1,
            17,
            MAX_PLAINTEXT,
            MAX_PLAINTEXT + 1,
            PAGE_SIZE,
            PAGE_SIZE * 3 + 19,
        ] {
            round_trip(&vec![0x5a; length]);
        }
    }

    #[test]
    fn tampered_nonce_ciphertext_and_tag_are_rejected() {
        let mut backend = backend();
        let record = write(&mut backend, &KEY, b"secret").unwrap();
        for byte in [
            0,
            NONCE_LEN - 1,
            NONCE_LEN,
            NONCE_LEN + 5,
            NONCE_LEN + 5 + TAG_LEN - 1,
        ] {
            let mut bytes = backend.get_ref().clone();
            bytes[record.offset as usize + byte] ^= 1;
            let mut tampered = Cursor::new(bytes);
            assert_eq!(
                read(&mut tampered, &KEY, record.offset, record.length)
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn wrong_offset_and_length_are_rejected() {
        let mut backend = backend();
        let record = write(&mut backend, &KEY, b"payload").unwrap();

        for (offset, length) in [
            (record.offset + PAGE_SIZE as u64, record.length),
            (record.offset, record.length - 1),
            (record.offset, record.length + 1),
            (record.offset, 0),
            (0, record.length),
            (record.offset, u64::MAX),
            (u64::MAX, record.length),
        ] {
            assert_eq!(
                read(&mut backend, &KEY, offset, length).unwrap_err().kind(),
                ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn short_backend_is_rejected() {
        let mut backend = backend();
        let record = write(&mut backend, &KEY, b"payload").unwrap();
        let cut = record.offset as usize + NONCE_LEN + b"payload".len() + TAG_LEN - 1;
        let mut truncated = Cursor::new(backend.get_ref()[..cut].to_vec());
        assert_eq!(
            read(&mut truncated, &KEY, record.offset, record.length)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
    }

    #[test]
    fn plaintext_is_not_stored_in_clear() {
        let mut backend = backend();
        let plaintext = vec![0x5a; PAGE_SIZE];
        let record = write(&mut backend, &KEY, &plaintext).unwrap();
        assert!(
            !backend.get_ref()[record.offset as usize..]
                .windows(plaintext.len())
                .any(|window| window == plaintext)
        );
    }
}
