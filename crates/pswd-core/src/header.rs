use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use getrandom::fill;
use std::io::{Error, ErrorKind, Read, Result, Seek, SeekFrom, Write};
use zeroize::{Zeroize, Zeroizing};

pub const PSWD_MAGIC: [u8; 8] = *b"\x89PSWD\r\n\x1a";
const VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const VAULT_KEY_LEN: usize = 32;
const VAULT_KEY_TAG_LEN: usize = 16;
const ENCRYPTED_VAULT_KEY_LEN: usize = VAULT_KEY_LEN + VAULT_KEY_TAG_LEN;
const FLAGS_LEN: usize = 3;
const FLAGS_OFFSET: u64 = 9;
const ROOT_A_OFFSET: u64 = 12;
const ROOT_B_OFFSET: u64 = 20;
const ROOT_FLAG_MASK: u8 = 0x80;

pub struct Header {
    pub version: u8,
    flags: [u8; FLAGS_LEN],
    root_a: u64,
    root_b: u64,
    pub vault_key: Zeroizing<[u8; VAULT_KEY_LEN]>,
    pub kdf_parameters: KdfParameters,
}

impl Header {
    pub fn new() -> Result<Self> {
        let mut vault_key = Zeroizing::new([0u8; VAULT_KEY_LEN]);
        fill(&mut *vault_key)?;

        Ok(Self {
            version: VERSION,
            flags: [0u8; FLAGS_LEN],
            root_a: 0,
            root_b: 0,
            vault_key,
            kdf_parameters: KdfParameters {
                memory_cost: 64 * 1024,
                time_cost: 3,
                parallelism: 1,
            },
        })
    }

    pub fn read_from(reader: &mut impl Read, master_password: &str) -> Result<Self> {
        verify_magic(reader)?;

        let mut version = [0u8; 1];
        reader.read_exact(&mut version)?;
        let version = version[0];

        if version != VERSION {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("Unsupported header version: {version}"),
            ));
        }

        let mut flags = [0u8; FLAGS_LEN];
        reader.read_exact(&mut flags)?;

        let mut root_a = [0u8; 8];
        reader.read_exact(&mut root_a)?;

        let mut root_b = [0u8; 8];
        reader.read_exact(&mut root_b)?;

        let mut salt = [0u8; SALT_LEN];
        reader.read_exact(&mut salt)?;

        let kdf_parameters = KdfParameters::read_from(reader)?;

        let mut nonce = [0u8; NONCE_LEN];
        reader.read_exact(&mut nonce)?;

        let mut ciphertext = [0u8; ENCRYPTED_VAULT_KEY_LEN];
        reader.read_exact(&mut ciphertext)?;

        let vault_key =
            decrypt_vault_key(master_password, &salt, &kdf_parameters, &nonce, &ciphertext)?;

        Ok(Self {
            version,
            flags,
            root_a: u64::from_le_bytes(root_a),
            root_b: u64::from_le_bytes(root_b),
            vault_key,
            kdf_parameters,
        })
    }

    pub fn write_root<W: Write + Seek>(&self, writer: &mut W) -> Result<()> {
        writer.seek(SeekFrom::Start(FLAGS_OFFSET))?;
        writer.write_all(&self.flags)?;

        let root_offset = if self.is_root_a() {
            ROOT_A_OFFSET
        } else {
            ROOT_B_OFFSET
        };
        writer.seek(SeekFrom::Start(root_offset))?;
        writer.write_all(&self.root().to_le_bytes())?;

        Ok(())
    }

    pub fn write_all(&self, writer: &mut impl Write, master_password: &str) -> Result<()> {
        writer.write_all(&PSWD_MAGIC)?;
        writer.write_all(&self.version.to_le_bytes())?;
        writer.write_all(&self.flags)?;
        writer.write_all(&self.root_a.to_le_bytes())?;
        writer.write_all(&self.root_b.to_le_bytes())?;

        let mut salt = [0u8; SALT_LEN];
        fill(&mut salt)?;

        let mut nonce = [0u8; NONCE_LEN];
        fill(&mut nonce)?;

        let ciphertext = encrypt_vault_key(
            master_password,
            &salt,
            &self.kdf_parameters,
            &nonce,
            &self.vault_key,
        )?;

        writer.write_all(&salt)?;
        self.kdf_parameters.write_to(writer)?;
        writer.write_all(&nonce)?;
        writer.write_all(&ciphertext)?;
        Ok(())
    }

    fn is_root_a(&self) -> bool {
        (self.flags[0] & ROOT_FLAG_MASK) != 0
    }

    pub fn update_root(&mut self, root: u64) {
        if self.is_root_a() {
            self.root_b = root
        } else {
            self.root_a = root
        }
        self.flags[0] ^= ROOT_FLAG_MASK;
    }

    pub fn root(&self) -> u64 {
        if self.is_root_a() {
            self.root_a
        } else {
            self.root_b
        }
    }
}

pub fn verify_magic(reader: &mut impl Read) -> Result<()> {
    let mut magic = [0u8; 8];
    reader.read_exact(&mut magic)?;
    if magic != PSWD_MAGIC {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "Invalid container magic",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParameters {
    pub memory_cost: u32,
    pub time_cost: u32,
    pub parallelism: u32,
}

impl KdfParameters {
    pub fn read_from(reader: &mut impl Read) -> Result<Self> {
        let mut buf = [0u8; 12];
        reader.read_exact(&mut buf)?;

        let memory_cost = u32::from_le_bytes(buf[0..4].try_into().map_err(Error::other)?);
        let time_cost = u32::from_le_bytes(buf[4..8].try_into().map_err(Error::other)?);
        let parallelism = u32::from_le_bytes(buf[8..12].try_into().map_err(Error::other)?);

        Ok(Self {
            memory_cost,
            time_cost,
            parallelism,
        })
    }

    pub fn write_to(&self, writer: &mut impl Write) -> Result<()> {
        writer.write_all(&self.memory_cost.to_le_bytes())?;
        writer.write_all(&self.time_cost.to_le_bytes())?;
        writer.write_all(&self.parallelism.to_le_bytes())?;
        Ok(())
    }
}

fn derive_key(
    master_password: &str,
    salt: &[u8; SALT_LEN],
    kdf_parameters: &KdfParameters,
) -> Result<Zeroizing<[u8; VAULT_KEY_LEN]>> {
    let params = Params::new(
        kdf_parameters.memory_cost,
        kdf_parameters.time_cost,
        kdf_parameters.parallelism,
        Some(VAULT_KEY_LEN),
    )
    .map_err(|e| Error::new(ErrorKind::InvalidData, e.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut derived_key = Zeroizing::new([0u8; VAULT_KEY_LEN]);
    argon2
        .hash_password_into(master_password.as_bytes(), salt, derived_key.as_mut())
        .map_err(|e| Error::other(e.to_string()))?;

    Ok(derived_key)
}

fn encrypt_vault_key(
    master_password: &str,
    salt: &[u8; SALT_LEN],
    kdf_parameters: &KdfParameters,
    nonce: &[u8; NONCE_LEN],
    vault_key: &[u8; VAULT_KEY_LEN],
) -> Result<[u8; ENCRYPTED_VAULT_KEY_LEN]> {
    let derived_key = derive_key(master_password, salt, kdf_parameters)?;
    let cipher = XChaCha20Poly1305::new(derived_key.as_ref().into());
    let nonce = XNonce::from_slice(nonce);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: vault_key,
                aad: &PSWD_MAGIC,
            },
        )
        .map_err(|e| Error::other(e.to_string()))?;

    ciphertext
        .try_into()
        .map_err(|_| Error::other("Unexpected encrypted vault key length"))
}

fn decrypt_vault_key(
    master_password: &str,
    salt: &[u8; SALT_LEN],
    kdf_parameters: &KdfParameters,
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8; ENCRYPTED_VAULT_KEY_LEN],
) -> Result<Zeroizing<[u8; VAULT_KEY_LEN]>> {
    let derived_key = derive_key(master_password, salt, kdf_parameters)?;
    let cipher = XChaCha20Poly1305::new(derived_key.as_ref().into());
    let nonce = XNonce::from_slice(nonce);

    let mut plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &PSWD_MAGIC,
            },
        )
        .map_err(|_| Error::new(ErrorKind::InvalidData, "Wrong password or corrupted header"))?;

    let vault_key: [u8; VAULT_KEY_LEN] = plaintext.as_slice().try_into().map_err(|_| {
        plaintext.zeroize();
        Error::new(ErrorKind::InvalidData, "Invalid vault key length")
    })?;
    plaintext.zeroize();

    Ok(Zeroizing::new(vault_key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn header_round_trip() {
        let header = Header::new().unwrap();
        let mut buf = Vec::new();
        header.write_all(&mut buf, "master").unwrap();
        assert_eq!(buf.len(), 128);

        let mut cursor = Cursor::new(buf);
        let read = Header::read_from(&mut cursor, "master").unwrap();

        assert_eq!(read.version, header.version);
        assert_eq!(read.flags, header.flags);
        assert_eq!(read.root_a, header.root_a);
        assert_eq!(read.root_b, header.root_b);
        assert_eq!(*read.vault_key, *header.vault_key);
    }

    #[test]
    fn root_update_round_trip() {
        let mut header = Header::new().unwrap();
        let mut cursor = Cursor::new(Vec::new());
        header.write_all(&mut cursor, "master").unwrap();

        header.update_root(42);
        header.write_root(&mut cursor).unwrap();

        cursor.set_position(0);
        let read = Header::read_from(&mut cursor, "master").unwrap();
        assert_eq!(read.root(), 42);
    }
}
