use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use getrandom::fill;
use std::io::{Error, ErrorKind, Read, Result, Write};
use zeroize::{Zeroize, Zeroizing};

pub const PSWD_MAGIC: [u8; 8] = *b"\x89PSWD\r\n\x1a";
const VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const VAULT_KEY_LEN: usize = 32;
const VAULT_KEY_TAG_LEN: usize = 16;
const ENCRYPTED_VAULT_KEY_LEN: usize = VAULT_KEY_LEN + VAULT_KEY_TAG_LEN;
const RESERVED_LEN: usize = 19;
const KDF_LEN: usize = 12;
// Bounds for untrusted KDF parameters read from a file. Defaults are
// 64 MiB / 3 / 1; cap malicious headers at 256 MiB / 5 / 4.
const MEMORY_COST_MAX: u32 = 256 * 1024; // 256 MiB, in KiB
const TIME_COST_MAX: u32 = 5;
const PARALLELISM_MAX: u32 = 4;
const VAULT_KEY_AAD_LEN: usize =
    PSWD_MAGIC.len() + 1 + RESERVED_LEN + SALT_LEN + KDF_LEN + NONCE_LEN;

pub struct Header {
    pub version: u8,
    reserved: [u8; RESERVED_LEN],
    pub vault_key: Zeroizing<[u8; VAULT_KEY_LEN]>,
    pub kdf_parameters: KdfParameters,
}

impl Header {
    pub fn new() -> Result<Self> {
        let mut vault_key = Zeroizing::new([0u8; VAULT_KEY_LEN]);
        fill(&mut *vault_key)?;

        Ok(Self {
            version: VERSION,
            reserved: [0u8; RESERVED_LEN],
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

        let mut reserved = [0u8; RESERVED_LEN];
        reader.read_exact(&mut reserved)?;

        let mut salt = [0u8; SALT_LEN];
        reader.read_exact(&mut salt)?;

        let kdf_parameters = KdfParameters::read_from(reader)?;
        kdf_parameters.validate()?;

        let mut nonce = [0u8; NONCE_LEN];
        reader.read_exact(&mut nonce)?;

        let mut ciphertext = [0u8; ENCRYPTED_VAULT_KEY_LEN];
        reader.read_exact(&mut ciphertext)?;

        let vault_key = decrypt_vault_key(
            master_password,
            version,
            &reserved,
            &salt,
            &kdf_parameters,
            &nonce,
            &ciphertext,
        )?;

        Ok(Self {
            version,
            reserved,
            vault_key,
            kdf_parameters,
        })
    }

    pub fn write_all(&self, writer: &mut impl Write, master_password: &str) -> Result<()> {
        writer.write_all(&PSWD_MAGIC)?;
        writer.write_all(&self.version.to_le_bytes())?;
        writer.write_all(&self.reserved)?;

        let mut salt = [0u8; SALT_LEN];
        fill(&mut salt)?;

        let mut nonce = [0u8; NONCE_LEN];
        fill(&mut nonce)?;

        let ciphertext = encrypt_vault_key(
            master_password,
            self.version,
            &self.reserved,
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

    /// Rejects untrusted values before they reach Argon2, which would
    /// otherwise try to allocate the requested amount of memory.
    pub(crate) fn validate(&self) -> Result<()> {
        if self.memory_cost == 0
            || self.memory_cost > MEMORY_COST_MAX
            || self.time_cost == 0
            || self.time_cost > TIME_COST_MAX
            || self.parallelism == 0
            || self.parallelism > PARALLELISM_MAX
        {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "KDF parameters out of allowed range",
            ));
        }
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

fn vault_key_aad(
    version: u8,
    reserved: &[u8; RESERVED_LEN],
    salt: &[u8; SALT_LEN],
    kdf_parameters: &KdfParameters,
    nonce: &[u8; NONCE_LEN],
) -> [u8; VAULT_KEY_AAD_LEN] {
    let mut aad = [0u8; VAULT_KEY_AAD_LEN];
    let mut offset = 0;
    aad[offset..offset + PSWD_MAGIC.len()].copy_from_slice(&PSWD_MAGIC);
    offset += PSWD_MAGIC.len();
    aad[offset] = version;
    offset += 1;
    aad[offset..offset + RESERVED_LEN].copy_from_slice(reserved);
    offset += RESERVED_LEN;
    aad[offset..offset + SALT_LEN].copy_from_slice(salt);
    offset += SALT_LEN;
    aad[offset..offset + 4].copy_from_slice(&kdf_parameters.memory_cost.to_le_bytes());
    offset += 4;
    aad[offset..offset + 4].copy_from_slice(&kdf_parameters.time_cost.to_le_bytes());
    offset += 4;
    aad[offset..offset + 4].copy_from_slice(&kdf_parameters.parallelism.to_le_bytes());
    offset += 4;
    aad[offset..offset + NONCE_LEN].copy_from_slice(nonce);
    aad
}

fn encrypt_vault_key(
    master_password: &str,
    version: u8,
    reserved: &[u8; RESERVED_LEN],
    salt: &[u8; SALT_LEN],
    kdf_parameters: &KdfParameters,
    nonce: &[u8; NONCE_LEN],
    vault_key: &[u8; VAULT_KEY_LEN],
) -> Result<[u8; ENCRYPTED_VAULT_KEY_LEN]> {
    let derived_key = derive_key(master_password, salt, kdf_parameters)?;
    let cipher = XChaCha20Poly1305::new(derived_key.as_ref().into());
    let aad = vault_key_aad(version, reserved, salt, kdf_parameters, nonce);
    let nonce = XNonce::from_slice(nonce);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: vault_key,
                aad: &aad,
            },
        )
        .map_err(|e| Error::other(e.to_string()))?;

    ciphertext
        .try_into()
        .map_err(|_| Error::other("Unexpected encrypted vault key length"))
}

fn decrypt_vault_key(
    master_password: &str,
    version: u8,
    reserved: &[u8; RESERVED_LEN],
    salt: &[u8; SALT_LEN],
    kdf_parameters: &KdfParameters,
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8; ENCRYPTED_VAULT_KEY_LEN],
) -> Result<Zeroizing<[u8; VAULT_KEY_LEN]>> {
    let derived_key = derive_key(master_password, salt, kdf_parameters)?;
    let cipher = XChaCha20Poly1305::new(derived_key.as_ref().into());
    let aad = vault_key_aad(version, reserved, salt, kdf_parameters, nonce);
    let nonce = XNonce::from_slice(nonce);

    let mut plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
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

    fn test_header() -> Header {
        let mut header = Header::new().unwrap();
        header.kdf_parameters = KdfParameters {
            memory_cost: 8,
            time_cost: 1,
            parallelism: 1,
        };
        header
    }

    #[test]
    fn header_round_trip() {
        let header = test_header();
        let mut buf = Vec::new();
        header.write_all(&mut buf, "master").unwrap();
        assert_eq!(buf.len(), 128);

        let mut cursor = Cursor::new(buf);
        let read = Header::read_from(&mut cursor, "master").unwrap();

        assert_eq!(read.version, header.version);
        assert_eq!(read.reserved, [0u8; RESERVED_LEN]);
        assert_eq!(read.kdf_parameters, header.kdf_parameters);
        assert_eq!(*read.vault_key, *header.vault_key);
    }

    #[test]
    fn aad_tamper_is_rejected() {
        let header = test_header();
        let mut buf = Vec::new();
        header.write_all(&mut buf, "master").unwrap();

        for offset in [8, 9, 28, 44, 56] {
            let mut tampered = buf.clone();
            tampered[offset] ^= 1;
            let error = Header::read_from(&mut Cursor::new(tampered), "master")
                .err()
                .unwrap();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
        }
    }

    #[test]
    fn kdf_limits_accept_the_maximum_and_reject_values_above_it() {
        KdfParameters {
            memory_cost: MEMORY_COST_MAX,
            time_cost: TIME_COST_MAX,
            parallelism: PARALLELISM_MAX,
        }
        .validate()
        .unwrap();

        for parameters in [
            KdfParameters {
                memory_cost: MEMORY_COST_MAX + 1,
                time_cost: 1,
                parallelism: 1,
            },
            KdfParameters {
                memory_cost: 8,
                time_cost: TIME_COST_MAX + 1,
                parallelism: 1,
            },
            KdfParameters {
                memory_cost: 8,
                time_cost: 1,
                parallelism: PARALLELISM_MAX + 1,
            },
        ] {
            assert_eq!(
                parameters.validate().unwrap_err().kind(),
                ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn absurd_kdf_parameters_are_rejected() {
        let header = test_header();
        let mut buf = Vec::new();
        header.write_all(&mut buf, "master").unwrap();

        // KDF fields live at 44..56: memory_cost, time_cost, parallelism.
        for (offset, value) in [
            (44, u32::MAX),
            (48, TIME_COST_MAX + 1),
            (52, PARALLELISM_MAX + 1),
            (44, 0),
        ] {
            let mut tampered = buf.clone();
            tampered[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            let error = Header::read_from(&mut Cursor::new(tampered), "master")
                .err()
                .unwrap();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
        }
    }
}
