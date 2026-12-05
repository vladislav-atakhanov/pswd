use std::io::{Error, ErrorKind, Read, Result, Seek, SeekFrom, Write};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::header::PSWD_MAGIC;

pub const COMMIT_A_OFFSET: u64 = 128;
pub const COMMIT_B_OFFSET: u64 = 160;
pub const COMMIT_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitSlot {
    A,
    B,
}

impl CommitSlot {
    pub fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    pub fn offset(self) -> u64 {
        match self {
            Self::A => COMMIT_A_OFFSET,
            Self::B => COMMIT_B_OFFSET,
        }
    }

    pub fn as_u8(self) -> u8 {
        match self {
            Self::A => 0,
            Self::B => 1,
        }
    }
}

const TAG_LEN: usize = 16;
const COMMIT_INFO: &[u8] = b"pswd-commit";

// Unique per record: the slot and the monotonic generation are already
// authenticated as AAD, so deriving the nonce from them avoids reuse.
fn commit_nonce(slot: CommitSlot, generation: u64) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    nonce[0] = slot.as_u8();
    nonce[1..9].copy_from_slice(&generation.to_le_bytes());
    nonce
}

pub struct CommitRecord {
    root: u64,
    generation: u64,
    tag: [u8; TAG_LEN],
}

impl CommitRecord {
    pub fn new(root: u64, generation: u64, vault_key: &[u8], slot: CommitSlot) -> Result<Self> {
        let subkey = commit_subkey(vault_key)?;
        let cipher = XChaCha20Poly1305::new(subkey.as_ref().into());
        let tag: [u8; TAG_LEN] = cipher
            .encrypt(
                XNonce::from_slice(&commit_nonce(slot, generation)),
                Payload {
                    msg: b"",
                    aad: &commit_aad(slot.as_u8(), root, generation),
                },
            )
            .map_err(|e| Error::other(e.to_string()))?
            .as_slice()
            .try_into()
            .map_err(|_| Error::other("Unexpected commit tag length"))?;

        Ok(Self {
            root,
            generation,
            tag,
        })
    }

    pub fn read_from<R: Read>(reader: &mut R, vault_key: &[u8], slot: CommitSlot) -> Result<Self> {
        let mut buf = [0u8; COMMIT_LEN];
        reader.read_exact(&mut buf)?;

        let root = u64::from_le_bytes(buf[0..8].try_into().map_err(Error::other)?);
        let generation = u64::from_le_bytes(buf[8..16].try_into().map_err(Error::other)?);
        let tag: [u8; TAG_LEN] = buf[16..].try_into().map_err(Error::other)?;

        let subkey = commit_subkey(vault_key)?;
        let cipher = XChaCha20Poly1305::new(subkey.as_ref().into());
        cipher
            .decrypt(
                XNonce::from_slice(&commit_nonce(slot, generation)),
                Payload {
                    msg: &tag,
                    aad: &commit_aad(slot.as_u8(), root, generation),
                },
            )
            .map_err(|_| Error::new(ErrorKind::InvalidData, "Invalid commit record"))?;

        Ok(Self {
            root,
            generation,
            tag,
        })
    }

    pub fn write_to<W: Write + Seek>(&self, writer: &mut W, offset: u64) -> Result<()> {
        writer.seek(SeekFrom::Start(offset))?;
        writer.write_all(&self.root.to_le_bytes())?;
        writer.write_all(&self.generation.to_le_bytes())?;
        writer.write_all(&self.tag)?;
        Ok(())
    }

    pub fn root(&self) -> u64 {
        self.root
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }
}

fn commit_subkey(vault_key: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let hkdf = Hkdf::<Sha256>::new(None, vault_key);
    let mut subkey = Zeroizing::new([0u8; 32]);
    hkdf.expand(COMMIT_INFO, subkey.as_mut())
        .map_err(|e| Error::other(e.to_string()))?;
    Ok(subkey)
}

fn commit_aad(slot: u8, root: u64, generation: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(PSWD_MAGIC.len() + 6 + 1 + 8 + 8);
    aad.extend_from_slice(&PSWD_MAGIC);
    aad.extend_from_slice(b"commit");
    aad.extend_from_slice(&slot.to_le_bytes());
    aad.extend_from_slice(&root.to_le_bytes());
    aad.extend_from_slice(&generation.to_le_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const VAULT_KEY: [u8; 32] = [42u8; 32];

    fn serialize(record: &CommitRecord) -> Vec<u8> {
        let mut buf = vec![0u8; COMMIT_LEN];
        record.write_to(&mut Cursor::new(&mut buf), 0).unwrap();
        buf
    }

    #[test]
    fn round_trip_both_slots() {
        for slot in [CommitSlot::A, CommitSlot::B] {
            let record = CommitRecord::new(42, 7, &VAULT_KEY, slot).unwrap();
            let buf = serialize(&record);
            assert_eq!(buf.len(), COMMIT_LEN);

            let read = CommitRecord::read_from(&mut Cursor::new(buf), &VAULT_KEY, slot).unwrap();
            assert_eq!(read.root(), 42);
            assert_eq!(read.generation(), 7);
        }
    }

    #[test]
    fn tampered_record_is_rejected() {
        let record = CommitRecord::new(42, 7, &VAULT_KEY, CommitSlot::A).unwrap();

        for offset in [0, 8, 16] {
            let mut buf = serialize(&record);
            buf[offset] ^= 1;
            let error = CommitRecord::read_from(&mut Cursor::new(buf), &VAULT_KEY, CommitSlot::A)
                .err()
                .unwrap();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
        }
    }

    #[test]
    fn slot_substitution_is_rejected() {
        let record = CommitRecord::new(42, 7, &VAULT_KEY, CommitSlot::A).unwrap();
        let buf = serialize(&record);

        let error = CommitRecord::read_from(&mut Cursor::new(buf), &VAULT_KEY, CommitSlot::B)
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn nonce_differs_per_generation() {
        let first = CommitRecord::new(42, 7, &VAULT_KEY, CommitSlot::A).unwrap();
        let second = CommitRecord::new(42, 8, &VAULT_KEY, CommitSlot::A).unwrap();
        assert_ne!(first.tag, second.tag);
    }
}
