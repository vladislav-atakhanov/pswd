use std::io::{BufRead, Error, ErrorKind, Read, Result, SeekFrom};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use getrandom::fill;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{DATA_START, StorageBackend};

const NONCE_PREFIX_LEN: usize = 16;
const TAG_LEN: usize = 16;
const CHUNK_SIZE: usize = 4096;
const INFO: &[u8] = b"pswd-data";

pub(crate) fn stored_len(length: u64) -> u64 {
    if length == 0 {
        return 0;
    }
    length
        .saturating_add(NONCE_PREFIX_LEN as u64)
        .saturating_add(
            length
                .div_ceil(CHUNK_SIZE as u64)
                .saturating_mul(TAG_LEN as u64),
        )
}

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
    let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
    fill(&mut nonce_prefix)?;
    backend.seek(SeekFrom::Start(offset))?;
    backend.write_all(&nonce_prefix)?;

    let cipher = XChaCha20Poly1305::new(key.into());
    for (index, chunk) in plaintext.chunks(CHUNK_SIZE).enumerate() {
        let nonce = chunk_nonce(&nonce_prefix, index as u64);
        let encrypted = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: chunk,
                    aad: &data_aad(offset, length, index as u64),
                },
            )
            .map_err(|_| Error::other("Could not encrypt data"))?;
        backend.write_all(&encrypted)?;
    }
    Ok(DataRef { offset, length })
}

pub fn read<'a, B: StorageBackend>(
    backend: &'a mut B,
    vault_key: &[u8; 32],
    offset: u64,
    length: u64,
) -> Result<DataReader<'a, B>> {
    read_with_key(backend, &*data_key(vault_key)?, offset, length)
}

pub(crate) fn read_with_key<'a, B: StorageBackend>(
    backend: &'a mut B,
    key: &[u8; 32],
    offset: u64,
    length: u64,
) -> Result<DataReader<'a, B>> {
    if length == 0 {
        if offset != 0 {
            return Err(invalid_data());
        }
    } else if offset < DATA_START {
        return Err(invalid_data());
    }
    let record_len = stored_len(length);
    let end = offset.checked_add(record_len).ok_or_else(invalid_data)?;
    if end > backend.len()? {
        return Err(invalid_data());
    }

    let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
    if length > 0 {
        backend.seek(SeekFrom::Start(offset))?;
        backend.read_exact(&mut nonce_prefix).map_err(map_eof)?;
    }
    Ok(DataReader {
        backend,
        key: Zeroizing::new(*key),
        offset,
        length,
        read: 0,
        nonce_prefix,
        buffer: Zeroizing::new(Vec::new()),
        buffer_position: 0,
        chunk_index: 0,
    })
}

#[derive(Debug)]
pub struct DataReader<'a, B: StorageBackend> {
    backend: &'a mut B,
    key: Zeroizing<[u8; 32]>,
    offset: u64,
    length: u64,
    read: u64,
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    buffer: Zeroizing<Vec<u8>>,
    buffer_position: usize,
    chunk_index: u64,
}

impl<B: StorageBackend> BufRead for DataReader<'_, B> {
    fn fill_buf(&mut self) -> Result<&[u8]> {
        if self.read == self.length {
            return Ok(&[]);
        }
        if self.buffer_position == self.buffer.len() {
            self.load_chunk()?;
        }
        Ok(&self.buffer[self.buffer_position..])
    }

    fn consume(&mut self, amount: usize) {
        let amount = amount.min(self.buffer.len() - self.buffer_position);
        self.buffer_position += amount;
        self.read += amount as u64;
    }
}

impl<B: StorageBackend> Read for DataReader<'_, B> {
    fn read(&mut self, output: &mut [u8]) -> Result<usize> {
        let buffer = self.fill_buf()?;
        let count = output.len().min(buffer.len());
        output[..count].copy_from_slice(&buffer[..count]);
        self.consume(count);
        Ok(count)
    }
}

impl<B: StorageBackend> DataReader<'_, B> {
    fn load_chunk(&mut self) -> Result<()> {
        let remaining = self.length - self.read;
        let chunk_len = remaining.min(CHUNK_SIZE as u64) as usize;
        let stored_offset = self
            .offset
            .checked_add(NONCE_PREFIX_LEN as u64)
            .and_then(|offset| {
                self.chunk_index
                    .checked_mul((CHUNK_SIZE + TAG_LEN) as u64)
                    .and_then(|delta| offset.checked_add(delta))
            })
            .ok_or_else(invalid_data)?;
        let mut encrypted = vec![0; chunk_len + TAG_LEN];
        self.backend.seek(SeekFrom::Start(stored_offset))?;
        self.backend.read_exact(&mut encrypted).map_err(map_eof)?;

        let cipher = XChaCha20Poly1305::new(self.key.as_ref().into());
        let nonce = chunk_nonce(&self.nonce_prefix, self.chunk_index);
        self.buffer = cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &encrypted,
                    aad: &data_aad(self.offset, self.length, self.chunk_index),
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| invalid_data())?;
        self.buffer_position = 0;
        self.chunk_index += 1;
        Ok(())
    }
}

fn chunk_nonce(prefix: &[u8; NONCE_PREFIX_LEN], index: u64) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    nonce[..NONCE_PREFIX_LEN].copy_from_slice(prefix);
    nonce[NONCE_PREFIX_LEN..].copy_from_slice(&index.to_le_bytes());
    nonce
}

pub(crate) fn data_key(vault_key: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let hkdf = Hkdf::<Sha256>::new(None, vault_key);
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf.expand(INFO, key.as_mut())
        .map_err(|_| Error::other("Could not derive data key"))?;
    Ok(key)
}

fn data_aad(offset: u64, length: u64, chunk_index: u64) -> [u8; 33] {
    let mut aad = [0u8; 33];
    aad[..INFO.len()].copy_from_slice(INFO);
    aad[INFO.len()..INFO.len() + 8].copy_from_slice(&offset.to_le_bytes());
    aad[INFO.len() + 8..INFO.len() + 16].copy_from_slice(&length.to_le_bytes());
    aad[INFO.len() + 16..].copy_from_slice(&chunk_index.to_le_bytes());
    aad
}

fn map_eof(error: Error) -> Error {
    if error.kind() == ErrorKind::UnexpectedEof {
        invalid_data()
    } else {
        error
    }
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
        let mut reader = read(&mut backend, &KEY, record.offset, record.length).unwrap();
        let mut actual = Zeroizing::new(Vec::new());
        reader.read_to_end(&mut actual).unwrap();
        assert_eq!(actual.as_slice(), data);
    }

    #[test]
    fn stored_len_tracks_prefix_and_per_chunk_tags() {
        assert_eq!(stored_len(0), 0);
        assert_eq!(stored_len(1), NONCE_PREFIX_LEN as u64 + 1 + TAG_LEN as u64);
        assert_eq!(
            stored_len(CHUNK_SIZE as u64),
            NONCE_PREFIX_LEN as u64 + CHUNK_SIZE as u64 + TAG_LEN as u64
        );
        assert_eq!(
            stored_len(CHUNK_SIZE as u64 + 1),
            NONCE_PREFIX_LEN as u64 + CHUNK_SIZE as u64 + 1 + 2 * TAG_LEN as u64
        );
    }

    #[test]
    fn round_trips_empty_short_and_chunk_boundaries() {
        for length in [
            0,
            1,
            17,
            CHUNK_SIZE,
            CHUNK_SIZE + 1,
            MAX_PLAINTEXT,
            PAGE_SIZE * 3 + 19,
        ] {
            round_trip(&vec![0x5a; length]);
        }
    }

    #[test]
    fn reads_only_the_requested_chunk_and_checks_each_chunk() {
        let mut backend = backend();
        let data = vec![0x5a; CHUNK_SIZE * 2 + 3];
        let record = write(&mut backend, &KEY, &data).unwrap();
        let mut reader = read(&mut backend, &KEY, record.offset, record.length).unwrap();
        let mut first = [0; 1];
        reader.read_exact(&mut first).unwrap();
        assert_eq!(first, [0x5a]);
        assert_eq!(reader.buffer.len(), CHUNK_SIZE);
        drop(reader);

        let tampered_at = record.offset as usize + NONCE_PREFIX_LEN + CHUNK_SIZE + TAG_LEN;
        backend.get_mut()[tampered_at] ^= 1;
        let mut reader = read(&mut backend, &KEY, record.offset, record.length).unwrap();
        let mut actual = Zeroizing::new(Vec::new());
        assert_eq!(
            reader.read_to_end(&mut actual).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(actual.len(), CHUNK_SIZE);
    }

    #[test]
    fn wrong_offset_and_length_are_rejected() {
        let mut backend = backend();
        let record = write(&mut backend, &KEY, b"payload").unwrap();
        for (offset, length) in [
            (record.offset + 4096, record.length),
            (record.offset, record.length + 1),
            (record.offset, 0),
            (0, record.length),
            (record.offset, u64::MAX),
            (u64::MAX, record.length),
        ] {
            assert_eq!(
                read(&mut backend, &KEY, offset, length)
                    .err()
                    .unwrap()
                    .kind(),
                ErrorKind::InvalidData
            );
        }

        let mut reader = read(&mut backend, &KEY, record.offset, record.length - 1).unwrap();
        assert_eq!(
            reader.read_to_end(&mut Vec::new()).unwrap_err().kind(),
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
