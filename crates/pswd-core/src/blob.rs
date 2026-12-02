use std::io::{Error, ErrorKind, Read, Result};

use zeroize::Zeroizing;

use crate::{MAX_PLAINTEXT, PAGE_SIZE, PageKind, PageStore, StorageBackend};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobRef {
    pub offset: u64,
    pub length: u64,
}

pub fn write_blob<B: StorageBackend>(
    backend: &mut B,
    page_store: &mut PageStore,
    generation: u64,
    plaintext: &[u8],
) -> Result<BlobRef> {
    let chunks = plaintext.len().div_ceil(MAX_PLAINTEXT);
    if u32::try_from(chunks.saturating_sub(1)).is_err() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "Blob has too many chunks",
        ));
    }

    let offset = page_store.next_offset();
    for (chunk_index, chunk) in plaintext.chunks(MAX_PLAINTEXT).enumerate() {
        let chunk_index = u32::try_from(chunk_index)
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "Blob has too many chunks"))?;
        page_store.alloc_write(backend, PageKind::Data, generation, chunk_index, chunk)?;
    }

    Ok(BlobRef {
        offset,
        length: u64::try_from(plaintext.len())
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "Blob is too large"))?,
    })
}

pub fn read_blob<'a, B: StorageBackend>(
    backend: &'a mut B,
    page_store: &'a PageStore,
    generation: u64,
    blob: BlobRef,
) -> BlobReader<'a, B> {
    BlobReader {
        backend,
        page_store,
        generation,
        blob,
        consumed: 0,
        next_chunk: 0,
        chunk: Zeroizing::new(Vec::new()),
        chunk_position: 0,
    }
}

pub struct BlobReader<'a, B: StorageBackend> {
    backend: &'a mut B,
    page_store: &'a PageStore,
    generation: u64,
    blob: BlobRef,
    consumed: u64,
    next_chunk: u32,
    chunk: Zeroizing<Vec<u8>>,
    chunk_position: usize,
}

impl<B: StorageBackend> BlobReader<'_, B> {
    fn load_chunk(&mut self) -> Result<()> {
        let remaining = self.blob.length - self.consumed;
        let expected_len = remaining.min(MAX_PLAINTEXT as u64) as usize;
        let page_offset = self
            .blob
            .offset
            .checked_add(
                u64::from(self.next_chunk)
                    .checked_mul(PAGE_SIZE as u64)
                    .ok_or_else(invalid_blob)?,
            )
            .ok_or_else(invalid_blob)?;
        let chunk = self.page_store.read(
            self.backend,
            page_offset,
            PageKind::Data,
            self.generation,
            self.next_chunk,
        )?;
        if chunk.len() != expected_len {
            return Err(invalid_blob());
        }
        self.chunk = chunk;
        self.chunk_position = 0;
        self.next_chunk = self.next_chunk.checked_add(1).ok_or_else(invalid_blob)?;
        Ok(())
    }
}

impl<B: StorageBackend> Read for BlobReader<'_, B> {
    fn read(&mut self, output: &mut [u8]) -> Result<usize> {
        if output.is_empty() || self.consumed == self.blob.length {
            return Ok(0);
        }

        let mut written = 0;
        while written < output.len() && self.consumed < self.blob.length {
            if self.chunk_position == self.chunk.len() {
                self.load_chunk()?;
            }
            let count = (output.len() - written).min(self.chunk.len() - self.chunk_position);
            output[written..written + count]
                .copy_from_slice(&self.chunk[self.chunk_position..self.chunk_position + count]);
            self.chunk_position += count;
            self.consumed += count as u64;
            written += count;
        }
        Ok(written)
    }
}

fn invalid_blob() -> Error {
    Error::new(ErrorKind::InvalidData, "Invalid or corrupted blob")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    use crate::{DATA_START, PageKind};

    const KEY: [u8; 32] = [42; 32];
    const GENERATION: u64 = 7;

    fn store() -> (Cursor<Vec<u8>>, PageStore) {
        let mut backend = Cursor::new(vec![0; DATA_START as usize]);
        let store = PageStore::new(&mut backend, &KEY).unwrap();
        (backend, store)
    }

    fn round_trip(data: &[u8]) {
        let (mut backend, mut page_store) = store();
        let blob = write_blob(&mut backend, &mut page_store, GENERATION, data).unwrap();
        let mut reader = read_blob(&mut backend, &page_store, GENERATION, blob);
        let mut actual = Vec::new();
        reader.read_to_end(&mut actual).unwrap();
        assert_eq!(actual, data);
    }

    #[test]
    fn round_trips_empty_small_and_chunk_boundaries() {
        for length in [
            0,
            17,
            MAX_PLAINTEXT,
            MAX_PLAINTEXT + 1,
            MAX_PLAINTEXT * 3 + 19,
        ] {
            round_trip(&vec![0x5a; length]);
        }
    }

    #[test]
    fn corrupted_chunk_and_wrong_chunk_index_are_rejected() {
        let (mut backend, mut page_store) = store();
        let data = vec![0x5a; MAX_PLAINTEXT + 1];
        let blob = write_blob(&mut backend, &mut page_store, GENERATION, &data).unwrap();
        let second_page = blob.offset as usize + PAGE_SIZE;

        let mut corrupted = backend.get_ref().clone();
        corrupted[second_page + 40] ^= 1;
        let mut corrupted = Cursor::new(corrupted);
        assert_eq!(
            read_blob(&mut corrupted, &page_store, GENERATION, blob)
                .read_to_end(&mut Vec::new())
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );

        let mut reordered = backend.get_ref().clone();
        reordered[second_page + 9..second_page + 13].copy_from_slice(&0u32.to_le_bytes());
        let mut reordered = Cursor::new(reordered);
        assert_eq!(
            read_blob(&mut reordered, &page_store, GENERATION, blob)
                .read_to_end(&mut Vec::new())
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
    }

    #[test]
    fn wrong_generation_kind_and_offset_are_rejected() {
        let (mut backend, mut page_store) = store();
        let blob = write_blob(&mut backend, &mut page_store, GENERATION, b"payload").unwrap();

        assert_eq!(
            read_blob(&mut backend, &page_store, GENERATION + 1, blob)
                .read_to_end(&mut Vec::new())
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );

        let mut wrong_kind = backend.get_ref().clone();
        wrong_kind[blob.offset as usize] = PageKind::TreeLeaf.as_u8();
        let mut wrong_kind = Cursor::new(wrong_kind);
        assert_eq!(
            read_blob(&mut wrong_kind, &page_store, GENERATION, blob)
                .read_to_end(&mut Vec::new())
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );

        let wrong_offset = BlobRef {
            offset: blob.offset + PAGE_SIZE as u64,
            ..blob
        };
        assert_eq!(
            read_blob(&mut backend, &page_store, GENERATION, wrong_offset)
                .read_to_end(&mut Vec::new())
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
    }

    #[test]
    fn truncated_chunks_and_inconsistent_length_are_rejected() {
        let (mut backend, mut page_store) = store();
        let data = vec![0x5a; MAX_PLAINTEXT + 1];
        let blob = write_blob(&mut backend, &mut page_store, GENERATION, &data).unwrap();

        let mut truncated =
            Cursor::new(backend.get_ref()[..blob.offset as usize + PAGE_SIZE].to_vec());
        assert_eq!(
            read_blob(&mut truncated, &page_store, GENERATION, blob)
                .read_to_end(&mut Vec::new())
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );

        let short_blob = BlobRef { length: 1, ..blob };
        assert_eq!(
            read_blob(&mut backend, &page_store, GENERATION, short_blob)
                .read_to_end(&mut Vec::new())
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
    }

    #[test]
    fn plaintext_is_not_stored_in_clear() {
        let (mut backend, mut page_store) = store();
        let plaintext = vec![0x5a; MAX_PLAINTEXT + 1];
        let blob = write_blob(&mut backend, &mut page_store, GENERATION, &plaintext).unwrap();
        assert!(
            !backend.get_ref()[blob.offset as usize..]
                .windows(plaintext.len())
                .any(|window| window == plaintext)
        );
    }
}
